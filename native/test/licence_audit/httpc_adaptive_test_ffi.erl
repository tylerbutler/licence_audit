-module(httpc_adaptive_test_ffi).
-export([request_with_invalid_options/1, reset/0, with_http_response/2,
    with_script/2, scripted_request/1, now_ms/0, elapsed_ms/0, sleep/1,
    attempts/0, waits/0, record_request/1, requests/0, with_retry_response/2,
    with_backlog_response/2, with_retry_responses/2, with_recorded_response/2,
    with_ipv6_recorded_response/2, with_ipv6_retry_responses/2, standalone_state/0,
    with_cooldown_extension/4]).

%% Call inside network.with_command; Action must perform admission in this
%% process using the production sleep. Keep the cooldown in the command state.
%% Gleam String/Int/fn() -> a map to binary/integer/fun(), and a is unchanged.
with_cooldown_extension(Host, InitialWaitMs, ExtendedWaitMs, Action)
        when is_binary(Host), is_integer(InitialWaitMs), InitialWaitMs > 0,
             is_integer(ExtendedWaitMs), ExtendedWaitMs > InitialWaitMs,
             is_function(Action, 0) ->
    State = case network_ffi:context() of
        undefined -> erlang:error(cooldown_extension_requires_command);
        Context -> Context
    end,
    nil = network_ffi:defer_host(Host,
        erlang:monotonic_time(millisecond) + InitialWaitMs),
    Owner = self(),
    Deadline = erlang:monotonic_time(millisecond) + 1000,
    {Pid, Ref} = spawn_monitor(fun() ->
        %% Do not inherit a guardian or create a separate command/ETS table.
        erlang:put({network_ffi, context}, State),
        observe_admission_sleep(Owner, Deadline),
        nil = network_ffi:defer_host(Host,
            erlang:monotonic_time(millisecond) + ExtendedWaitMs)
    end),
    Result = try Action()
    catch Class:Reason:Stack ->
        stop_cooldown_helper(Pid, Ref),
        erlang:raise(Class, Reason, Stack)
    end,
    try
        receive
            {'DOWN', Ref, process, Pid, normal} -> Result;
            {'DOWN', Ref, process, Pid, HelperReason} ->
                erlang:error({cooldown_extension_failed, HelperReason})
        after 1500 ->
            stop_cooldown_helper(Pid, Ref),
            erlang:error(cooldown_extension_join_timeout)
        end
    after erlang:demonitor(Ref, [flush])
    end.

observe_admission_sleep(Owner, Deadline) ->
    case erlang:monotonic_time(millisecond) >= Deadline of
        true -> exit(cooldown_sleep_not_observed);
        false ->
            case process_info(Owner, current_function) of
                {current_function, {timer, sleep, 1}} -> ok;
                undefined -> exit(cooldown_action_process_stopped);
                _ ->
                    %% Polling cadence only: publication is gated on observing
                    %% the real sleep, never on an assumed elapsed delay.
                    receive after 1 -> ok end,
                    observe_admission_sleep(Owner, Deadline)
            end
    end.

stop_cooldown_helper(Pid, Ref) ->
    exit(Pid, kill),
    try
        receive
            {'DOWN', Ref, process, Pid, _} -> ok
        after 1000 -> erlang:error(cooldown_extension_cleanup_timeout)
        end
    after erlang:demonitor(Ref, [flush])
    end.

standalone_state() ->
    undefined = network_ffi:context(),
    Keys = [family, ipv6_hosts, warning],
    Saved = [{Key, erlang:erase({httpc_adaptive_ffi, Key})} || Key <- Keys],
    try
        unknown = httpc_adaptive_ffi:selected_family(),
        false = httpc_adaptive_ffi:ipv6_host_verified(<<"first.invalid">>),
        none = httpc_adaptive_ffi:take_warning(),
        httpc_adaptive_ffi:remember_ipv6_host(<<"first.invalid">>),
        httpc_adaptive_ffi:remember_ipv6_host(<<"second.invalid">>),
        httpc_adaptive_ffi:remember_ipv6_host(<<"first.invalid">>),
        use_ipv6 = httpc_adaptive_ffi:selected_family(),
        [<<"first.invalid">>, <<"second.invalid">>] =
            erlang:get({httpc_adaptive_ffi, ipv6_hosts}),
        httpc_adaptive_ffi:fallback_to_ipv4(<<"standalone">>),
        httpc_adaptive_ffi:remember_ipv6_host(<<"late.invalid">>),
        use_ipv4 = httpc_adaptive_ffi:selected_family(),
        true = httpc_adaptive_ffi:ipv6_host_verified(<<"first.invalid">>),
        true = httpc_adaptive_ffi:ipv6_host_verified(<<"second.invalid">>),
        true = httpc_adaptive_ffi:ipv6_host_verified(<<"late.invalid">>),
        {some, <<"standalone">>} = httpc_adaptive_ffi:take_warning(),
        none = httpc_adaptive_ffi:take_warning(),
        undefined = erlang:get({httpc_adaptive_ffi, warning}),
        nil
    after
        lists:foreach(fun
            ({Key, undefined}) -> erlang:erase({httpc_adaptive_ffi, Key});
            ({Key, Value}) -> erlang:put({httpc_adaptive_ffi, Key}, Value)
        end, Saved)
    end.

with_script(Responses, Action) ->
    reset(),
    Table = ets:new(?MODULE, [public, set]),
    ets:insert(Table, [{responses, Responses}, {position, 0},
        {now, 1700000000000}, {elapsed, 0}, {attempts, 0}, {wait_count, 0}]),
    erlang:put({?MODULE, script}, Table),
    try Action()
    after
        reset(),
        erlang:erase({?MODULE, script}),
        ets:delete(Table)
    end.

script_table() ->
    case erlang:get({?MODULE, script}) of
        undefined ->
            {dictionary, Dictionary} = process_info(network_ffi:command_owner(), dictionary),
            proplists:get_value({?MODULE, script}, Dictionary);
        Table -> Table
    end.

scripted_request(Request) ->
    Table = script_table(),
    Position = ets:update_counter(Table, position, 1),
    Response = lists:nth(Position, ets:lookup_element(Table, responses, 2)),
    record_request(Request),
    Response.

record_request(Request) ->
    Table = script_table(),
    Index = ets:update_counter(Table, attempts, 1),
    ets:insert(Table, {{request, Index}, Request}),
    nil.

requests() ->
    [Request || {{request, _}, Request} <- lists:sort(ets:tab2list(script_table()))].

with_backlog_response(Response, Client) ->
    with_retry_response({backlog, Response}, Client).

with_retry_responses(Responses, Client) ->
    with_retry_response({sequence, Responses}, Client).

with_retry_response(Response, Client) ->
    {Result, Count, _Requests} = with_recorded_responses(Response, Client),
    {Result, Count}.

with_recorded_response(Response, Client) ->
    {Result, _Count, Requests} = with_recorded_responses(Response, Client),
    {Result, Requests}.

with_ipv6_retry_responses(Responses, Client) ->
    with_ipv6_recorded_response({sequence, Responses}, Client).

%% Leave family selection unknown so the production client performs its HEAD
%% probe. Raw request binaries use the same representation as the IPv4 fixture.
with_ipv6_recorded_response(Response, Client) ->
    reset(),
    {Result, _Count, Requests} = with_recorded_responses(Response, Client,
        [binary, {active, false}, inet6, {ip, {0, 0, 0, 0, 0, 0, 0, 1}}],
        <<"http://[::1]:">>, fun() -> ok end),
    {Result, Requests}.

with_recorded_responses(Response, Client) ->
    with_recorded_responses(Response, Client,
        [binary, {active, false}, {ip, {127, 0, 0, 1}}],
        <<"http://127.0.0.1:">>, fun httpc_adaptive_ffi:select_ipv4/0).

with_recorded_responses(Response, Client, ListenOptions, UrlPrefix, Initialise) ->
    {ok, _} = application:ensure_all_started(gun),
    Before = connection_pids(),
    {ok, Listener} = gen_tcp:listen(0, ListenOptions),
    {ok, Port} = inet:port(Listener),
    Owner = self(),
    {Pid, Ref} = spawn_monitor(fun() -> retry_server(Listener, Response, Owner, 0) end),
    Initialise(),
    try
        Result = Client(<<UrlPrefix/binary, (integer_to_binary(Port))/binary, "/">>),
        timer:sleep(100),
        [] = connection_pids() -- Before,
        {messages, Messages} = process_info(self(), messages),
        [] = [Message || Message <- Messages, is_gun_message(Message)],
        ok = gen_tcp:close(Listener),
        receive {retry_server_count, Pid, Count} ->
            Requests = [receive {retry_raw_request, Pid, Bytes} -> Bytes end
                || _ <- lists:seq(1, Count)],
            {Result, Count, Requests}
        after 5000 -> erlang:error(retry_server_timeout)
        end
    after
        gen_tcp:close(Listener),
        receive
            {'DOWN', Ref, process, Pid, normal} -> ok;
            {'DOWN', Ref, process, Pid, Reason} -> erlang:error({retry_server_failed, Reason})
        after 5000 ->
            exit(Pid, kill),
            receive {'DOWN', Ref, process, Pid, _} -> ok end,
            erlang:error(retry_server_timeout)
        end,
        reset()
    end.

retry_server(Listener, Response, Owner, Count) ->
    case gen_tcp:accept(Listener) of
        {ok, Socket} ->
            try
                Received = receive_request(Socket, <<>>),
                Owner ! {retry_raw_request, self(), Received},
                case Response of
                    {backlog, Bytes} ->
                        erlang:suspend_process(Owner),
                        try
                            ok = gen_tcp:send(Socket, Bytes),
                            timer:sleep(100)
                        after erlang:resume_process(Owner)
                        end;
                    {sequence, Responses} ->
                        ok = gen_tcp:send(Socket, lists:nth(Count + 1, Responses));
                    Bytes -> ok = gen_tcp:send(Socket, Bytes)
                end
            after gen_tcp:close(Socket)
            end,
            retry_server(Listener, Response, Owner, Count + 1);
        {error, closed} -> Owner ! {retry_server_count, self(), Count}
    end.

receive_request(Socket, Received) ->
    Complete = case binary:split(Received, <<"\r\n\r\n">>) of
        [Headers, Body] ->
            Length = case re:run(Headers,
                <<"(?i)(?:^|\\r\\n)content-length:\\s*([0-9]+)">>,
                [{capture, [1], binary}]) of
                {match, [Value]} -> binary_to_integer(Value);
                nomatch -> 0
            end,
            byte_size(Body) >= Length;
        [_] -> false
    end,
    case Complete of
        true -> Received;
        false ->
            {ok, Bytes} = gen_tcp:recv(Socket, 0, 5000),
            receive_request(Socket, <<Received/binary, Bytes/binary>>)
    end.

connection_pids() ->
    [Pid || {_, Pid, _, _} <- supervisor:which_children(gun_conns_sup),
        is_pid(Pid), is_process_alive(Pid)].

is_gun_message(Message) when is_tuple(Message), tuple_size(Message) > 0 ->
    lists:member(element(1, Message),
        [gun_up, gun_down, gun_error, gun_response, gun_data, gun_inform,
            gun_trailers, gun_push, gun_upgrade, gun_ws]);
is_gun_message(_) -> false.

attempts() -> ets:lookup_element(script_table(), attempts, 2).
waits() ->
    [Wait || {{wait, _}, Wait} <- lists:sort(ets:tab2list(script_table()))].
now_ms() -> ets:lookup_element(script_table(), now, 2).
elapsed_ms() -> ets:lookup_element(script_table(), elapsed, 2).

sleep(Milliseconds) ->
    Table = script_table(),
    ets:update_counter(Table, now, Milliseconds),
    ets:update_counter(Table, elapsed, Milliseconds),
    Index = ets:update_counter(Table, wait_count, 1),
    ets:insert(Table, {{wait, Index}, Milliseconds}),
    nil.

request_with_invalid_options(HasBody) ->
    {Method, Headers} = case HasBody of
        true -> {<<"POST">>, [{<<"content-type">>, <<"text/plain">>}]};
        false -> {<<"GET">>, []}
    end,
    %% An invalid timeout raises badarith in deadline arithmetic before opening
    %% resources, exercising the current transport's exception mapping.
    {error, Error} = httpc_adaptive_ffi:request_without_retry(
        <<"example.invalid">>, 443, true, <<"/">>, Method, Headers, <<>>,
        not_an_integer, ipv4, false),
    Error.

%% Injected Gleam transports bypass Gun. Use real loopback TCP for malformed
%% responses/disconnects and OTP try/after to clear sockets and transport state
%% even when a test assertion raises.
reset() ->
    erlang:erase({httpc_adaptive_ffi, family}),
    erlang:erase({httpc_adaptive_ffi, ipv6_hosts}),
    erlang:erase({httpc_adaptive_ffi, warning}),
    httpc_adaptive_ffi:reset_retry_state().

with_http_response(Response, Client) ->
    {ok, _} = application:ensure_all_started(inets),
    {ok, _} = application:ensure_all_started(gun),
    {ok, Listener} = gen_tcp:listen(0, [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Listener),
    {Pid, Ref} = spawn_monitor(fun() ->
        {ok, Socket} = gen_tcp:accept(Listener, 5000),
        {ok, _Request} = gen_tcp:recv(Socket, 0, 5000),
        case Response of
            <<>> -> ok;
            _ -> ok = gen_tcp:send(Socket, Response)
        end,
        ok = gen_tcp:close(Socket)
    end),
    httpc_adaptive_ffi:fallback_to_ipv4(<<"test">>),
    try Client(<<"http://127.0.0.1:", (integer_to_binary(Port))/binary, "/">>)
    after
        gen_tcp:close(Listener),
        receive
            {'DOWN', Ref, process, Pid, normal} -> ok;
            {'DOWN', Ref, process, Pid, Reason} -> erlang:error({server_failed, Reason})
        after 5000 ->
            exit(Pid, kill),
            receive {'DOWN', Ref, process, Pid, _} -> ok end,
            erlang:error(server_timeout)
        end,
        reset()
    end.
