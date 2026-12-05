-module(network_test_ffi).
-export([with_state/1, work/3, blocked/2, count/2, increment/2,
    workers_stopped/1, record_worker/2, kill_caller/2,
    with_peer/2, assert_drained/1, interrupt_http/2,
    probe_owner_recovery/0, cancelled_open_replies/0, queued_open_deadline/0,
    preparation_failure/0, early_connection_error/1, early_archive_error/1,
    delayed_guardian_reply/0, pending_down_waiter/0,
    lose_guardian/0, unconfirmed_open/0,
    shared_ipv6_hosts/0, late_ipv6_after_fallback/0, shared_warning_take/0,
    warning_producer_take/0, command_state_isolation/0,
    with_project/2,
    now_ms/0, elapsed_ms/0, sleep/1]).

with_state(Action) ->
    State = ets:new(?MODULE, [set, public]),
    ets:insert(State, [{active, 0}, {maximum, 0}, {admitted, 0},
        {calls, 0}, {closed, 0}]),
    try Action(State)
    after
        Pids = [Pid || {{process, _}, Pid} <- ets:tab2list(State)],
        Watches = [{Pid, erlang:monitor(process, Pid)} || Pid <- Pids],
        lists:foreach(fun(Pid) -> exit(Pid, kill) end, Pids),
        lists:foreach(fun({Pid, Watch}) ->
            receive {'DOWN', Watch, process, Pid, _} -> ok
            after 1000 -> error(test_process_not_stopped)
            end
        end, Watches),
        ets:delete(State)
    end.

count(State, <<"maximum">>) -> count(State, maximum);
count(State, <<"calls">>) -> count(State, calls);
count(State, Key) ->
    case ets:lookup(State, Key) of [] -> 0; [{Key, Value}] -> Value end.

increment(State, Key) -> ets:update_counter(State, Key, 1, {Key, 0}).
now_ms() -> erlang:system_time(millisecond).
elapsed_ms() -> erlang:monotonic_time(millisecond).
sleep(Milliseconds) -> timer:sleep(Milliseconds), nil.

shared_ipv6_hosts() ->
    isolated(fun() ->
        network_ffi:with_command(fun() ->
            Hosts = [<<"first.invalid">>, <<"second.invalid">>],
            with_workers([fun() -> httpc_adaptive_ffi:remember_ipv6_host(Host) end
                || Host <- Hosts], fun(Tag, Workers) ->
                release_workers(Tag, Workers),
                [nil, nil] = worker_results(Tag, Workers),
                use_ipv6 = httpc_adaptive_ffi:selected_family(),
                lists:foreach(fun(Host) ->
                    true = httpc_adaptive_ffi:ipv6_host_verified(Host),
                    %% Assert the per-host storage contract as well as behavior.
                    %% The old shared-list implementation fails deterministically,
                    %% independent of whether the two writes happened to overlap.
                    [{{ipv6_host, Host}, true}] =
                        ets:lookup(network_ffi:context(), {ipv6_host, Host})
                end, Hosts),
                false = httpc_adaptive_ffi:ipv6_host_verified(<<"other.invalid">>),
                [] = ets:lookup(network_ffi:context(), ipv6_hosts),
                nil
            end)
        end)
    end).

late_ipv6_after_fallback() ->
    isolated(fun() ->
        network_ffi:with_command(fun() ->
            with_workers([fun() ->
                httpc_adaptive_ffi:remember_ipv6_host(<<"late.invalid">>)
            end], fun(Tag, Workers) ->
                %% The worker has the shared context, but cannot remember until
                %% fallback has completed. No probe lock serialises these calls.
                httpc_adaptive_ffi:fallback_to_ipv4(<<"fallback">>),
                release_workers(Tag, Workers),
                [nil] = worker_results(Tag, Workers),
                use_ipv4 = httpc_adaptive_ffi:selected_family(),
                true = httpc_adaptive_ffi:ipv6_host_verified(<<"late.invalid">>),
                {some, <<"fallback">>} = httpc_adaptive_ffi:take_warning(),
                none = httpc_adaptive_ffi:take_warning(),
                nil
            end)
        end)
    end).

%% Return the actual native Option values so the Gleam caller can check the
%% boundary: exactly one Some("shared warning") and seven None values.
shared_warning_take() ->
    isolated(fun() ->
        network_ffi:with_command(fun() ->
            Take = warning_take_subject(),
            Deterministic = warning_take_schedule(Take, atomic, 8,
                <<"shared warning">>, fun() -> ok end),
            [{some, <<"shared warning">>}] =
                [Result || Result <- Deterministic, Result =/= none],
            %% Prove that the schedule exposes duplicate consumption, rather
            %% than merely running several whole operations concurrently.
            Duplicates = lists:duplicate(8, {some, <<"shared warning">>}),
            Duplicates = warning_take_schedule(Take, lookup_delete, 8,
                <<"shared warning">>, fun() -> ok end),
            httpc_adaptive_ffi:fallback_to_ipv4(<<"shared warning">>),
            with_workers(lists:duplicate(8, fun httpc_adaptive_ffi:take_warning/0),
                fun(Tag, Workers) ->
                    release_workers(Tag, Workers),
                    Results = worker_results(Tag, Workers),
                    [{some, <<"shared warning">>}] =
                        [Result || Result <- Results, Result =/= none],
                    none = httpc_adaptive_ffi:take_warning(),
                    [] = ets:lookup(network_ffi:context(), warning),
                    Results
                end)
        end)
    end).

warning_producer_take() ->
    isolated(fun() ->
        network_ffi:with_command(fun() ->
            Take = warning_take_subject(),
            Publish = fun() ->
                httpc_adaptive_ffi:fallback_to_ipv4(<<"second">>)
            end,
            [{some, <<"first">>}] =
                warning_take_schedule(Take, atomic, 1, <<"first">>, Publish),
            {some, <<"second">>} = httpc_adaptive_ffi:take_warning(),
            %% The same production body with only its ETS take replaced by
            %% lookup/delete must lose the intervening publication.
            [{some, <<"first">>}] =
                warning_take_schedule(Take, lookup_delete, 1, <<"first">>, Publish),
            none = httpc_adaptive_ffi:take_warning(),
            httpc_adaptive_ffi:fallback_to_ipv4(<<"first">>),
            with_workers([
                fun() -> httpc_adaptive_ffi:fallback_to_ipv4(<<"second">>) end,
                fun httpc_adaptive_ffi:take_warning/0
            ], fun(Tag, Workers) ->
                release_workers(Tag, Workers),
                [nil, Taken] = worker_results(Tag, Workers),
                Remaining = httpc_adaptive_ffi:take_warning(),
                %% Last-write-wins publication is unchanged. A take either
                %% precedes or follows publication, never erases a newer value.
                case {Taken, Remaining} of
                    {{some, <<"first">>}, {some, <<"second">>}} -> ok;
                    {{some, <<"second">>}, none} -> ok;
                    Other -> error({warning_lost, Other})
                end,
                nil
            end)
        end)
    end).

%% Interpret the actual source function, not a second implementation of take.
%% erl_eval's synchronous external-call handler supplies a test-only boundary
%% after an ETS read/removal has returned and before the next expression runs.
%% A source mutation to lookup followed by delete therefore stops *between*
%% those operations. Atomic take stops after removal, without waiting for a
%% lookup that will never occur. The compiled public path is also checked above.
%% No production hooks, scheduler assumptions, tracing or code reloads are used.
warning_take_subject() ->
    {ok, Forms} = epp:parse_file("src/licence_audit/network_ffi.erl", [], []),
    [{function, Line, state_take, 2, Clauses}] =
        [Form || Form = {function, _, state_take, 2, _} <- Forms],
    fun(Mode) ->
        External = fun
            ({ets, take}, [State, Key]) when Mode =:= lookup_delete ->
                Found = ets:lookup(State, Key),
                warning_take_checkpoint(),
                ets:delete(State, Key),
                Found;
            ({ets, Operation}, Arguments)
                    when Operation =:= take; Operation =:= lookup ->
                Found = apply(ets, Operation, Arguments),
                warning_take_checkpoint(),
                Found;
            ({Module, Function}, Arguments) ->
                apply(Module, Function, Arguments)
        end,
        Local = fun(Function, Arguments) ->
            apply(network_ffi, Function, Arguments)
        end,
        {value, Subject, _} = erl_eval:expr(
            {'fun', Line, {clauses, Clauses}}, erl_eval:new_bindings(),
            {value, Local}, {value, External}),
        case Subject(warning, undefined) of
            undefined -> none;
            Warning -> {some, Warning}
        end
    end.

warning_take_schedule(Take, Mode, Count, Warning, During) ->
    httpc_adaptive_ffi:fallback_to_ipv4(Warning),
    Owner = self(),
    Barrier = make_ref(),
    try
        with_workers(lists:duplicate(Count, fun() ->
            erlang:put({?MODULE, warning_barrier}, {Owner, Barrier}),
            Take(Mode)
        end), fun(Tag, Workers) ->
            release_workers(Tag, Workers),
            lists:foreach(fun({Pid, Monitor}) ->
                receive
                    {Barrier, Pid, checkpoint} -> ok;
                    {'DOWN', Monitor, process, Pid, Reason} ->
                        error({warning_checkpoint_worker_failed, Reason})
                after 1000 -> error(warning_checkpoint_timeout)
                end
            end, Workers),
            During(),
            lists:foreach(fun({Pid, _}) ->
                Pid ! {Barrier, continue}
            end, Workers),
            worker_results(Tag, Workers)
        end)
    after
        %% with_workers has joined every sender before this final drain.
        flush_state_messages(Barrier)
    end.

warning_take_checkpoint() ->
    {Owner, Barrier} = erlang:get({?MODULE, warning_barrier}),
    Owner ! {Barrier, self(), checkpoint},
    receive {Barrier, continue} -> ok
    after 1000 -> error(warning_checkpoint_release_timeout)
    end.

command_state_isolation() ->
    isolated(fun() ->
        Previous = network_ffi:with_command(fun() ->
            State = network_ffi:context(),
            Caller = self(),
            Caller = network_ffi:command_owner(),
            httpc_adaptive_ffi:remember_ipv6_host(<<"previous.invalid">>),
            httpc_adaptive_ffi:fallback_to_ipv4(<<"previous warning">>),
            network_ffi:with_command(fun() ->
                State = network_ffi:context(),
                use_ipv4 = httpc_adaptive_ffi:selected_family()
            end),
            State
        end),
        undefined = ets:info(Previous),
        undefined = network_ffi:context(),
        network_ffi:with_command(fun() ->
            unknown = httpc_adaptive_ffi:selected_family(),
            false = httpc_adaptive_ffi:ipv6_host_verified(<<"previous.invalid">>),
            none = httpc_adaptive_ffi:take_warning(),
            nil
        end),
        %% Preserve explicit standalone seeding, translating the list to keys.
        httpc_adaptive_ffi:remember_ipv6_host(<<"seed.invalid">>),
        httpc_adaptive_ffi:fallback_to_ipv4(<<"standalone warning">>),
        network_ffi:with_command(fun() ->
            use_ipv4 = httpc_adaptive_ffi:selected_family(),
            true = httpc_adaptive_ffi:ipv6_host_verified(<<"seed.invalid">>),
            [] = ets:lookup(network_ffi:context(), ipv6_hosts),
            none = httpc_adaptive_ffi:take_warning(),
            nil
        end),
        {some, <<"standalone warning">>} = httpc_adaptive_ffi:take_warning(),
        nil
    end).

%% A fresh process prevents helpers from changing the test caller's standalone
%% state. These helpers need only OTP and the native modules, not Gun or weft.
isolated(Action) ->
    with_workers([fun() ->
        erlang:erase({network_ffi, context}),
        Action()
    end], fun(Tag, Workers) ->
        release_workers(Tag, Workers),
        [Result] = worker_results(Tag, Workers),
        Result
    end).

with_workers(Actions, Run) ->
    Caller = self(),
    Tag = make_ref(),
    State = network_ffi:context(),
    Workers = [spawn_monitor(fun() ->
        erlang:put({network_ffi, context}, State),
        Caller ! {Tag, self(), ready},
        receive {Tag, go} -> ok
        after 1000 -> error(state_worker_barrier_timeout)
        end,
        Result = Action(),
        Caller ! {Tag, self(), {result, Result}}
    end) || Action <- Actions],
    try
        lists:foreach(fun({Pid, _}) ->
            receive {Tag, Pid, ready} -> ok
            after 1000 -> error(state_worker_not_ready)
            end
        end, Workers),
        Run(Tag, Workers)
    after
        %% Fresh monitors also work when worker_results consumed a crash DOWN.
        Watches = [{Pid, erlang:monitor(process, Pid)} || {Pid, _} <- Workers],
        lists:foreach(fun({Pid, _}) -> exit(Pid, kill) end, Workers),
        lists:foreach(fun({Pid, Watch}) ->
            receive {'DOWN', Watch, process, Pid, _} -> ok
            after 1000 -> error(state_worker_not_stopped)
            end
        end, Watches),
        lists:foreach(fun({_, Monitor}) ->
            erlang:demonitor(Monitor, [flush])
        end, Workers),
        flush_state_messages(Tag)
    end.

release_workers(Tag, Workers) ->
    lists:foreach(fun({Pid, _}) -> Pid ! {Tag, go} end, Workers).

worker_results(Tag, Workers) ->
    [receive
        {Tag, Pid, {result, Result}} -> Result;
        {'DOWN', Monitor, process, Pid, Reason} ->
            error({state_worker_failed, Reason})
    after 1000 -> error(state_worker_result_timeout)
    end || {Pid, Monitor} <- Workers].

flush_state_messages(Tag) ->
    receive {Tag, _, _} -> flush_state_messages(Tag)
    after 0 -> ok
    end.

lose_guardian() ->
    Guardian = erlang:get({network_ffi, guardian}),
    Monitor = erlang:monitor(process, Guardian),
    exit(Guardian, kill),
    receive {'DOWN', Monitor, process, Guardian, killed} -> nil end.

unconfirmed_open() ->
    {error, timeout} = network_ffi:open(fun() ->
        network_ffi:gun_options(#{transport => tcp}),
        receive never -> {error, never} end
    end, elapsed_ms() + 80),
    nil.

with_project(Archive, Action) ->
    Root = filename:join(["build", "tmp",
        "bounded-command-" ++ integer_to_list(erlang:unique_integer([positive]))]),
    Manifest = filename:join(Root, "manifest.toml"),
    Config = filename:join(Root, "gleam.toml"),
    ok = filelib:ensure_dir(Manifest),
    Checksum = binary:encode_hex(crypto:hash(sha256, Archive)),
    Packages = [io_lib:format(
        " { name = \"package~B\", version = \"1.0.0\", source = \"hex\", "
        "outer_checksum = \"~s\", requirements = [] },\n", [Index, Checksum])
        || Index <- lists:seq(0, 7)],
    ok = file:write_file(Manifest, ["packages = [\n", Packages, "]\n"]),
    ok = file:write_file(Config,
        <<"name = \"bounded_fixture\"\nversion = \"1.0.0\"\n">>),
    try Action(unicode:characters_to_binary(Root))
    after
        ok = file:delete(Manifest),
        ok = file:delete(Config),
        ok = file:del_dir(Root)
    end.

probe_owner_recovery() ->
    network_ffi:with_command(fun() ->
        State = network_ffi:context(),
        Caller = self(),
        {Owner, Monitor} = spawn_monitor(fun() ->
            erlang:put({network_ffi, context}, State),
            network_ffi:shared_probe(<<"interrupted.invalid">>, fun() ->
                Caller ! probe_locked,
                receive never -> {ok, ipv6} end
            end)
        end),
        try
            receive probe_locked -> ok
            after 1000 -> error(probe_not_started)
            end,
            exit(Owner, kill),
            receive {'DOWN', Monitor, process, Owner, killed} -> ok
            after 1000 -> error(probe_owner_not_stopped)
            end,
            {ok, ipv6} = network_ffi:shared_probe(<<"other.invalid">>,
                fun() -> {ok, ipv6} end),
            {error, {request_failed, _}} =
                network_ffi:shared_probe(<<"interrupted.invalid">>,
                    fun() -> error(interrupted_probe_repeated) end),
            nil
        after
            exit(Owner, kill),
            erlang:demonitor(Monitor, [flush])
        end
    end).

cancelled_open_replies() ->
    network_ffi:with_command(fun() ->
        {error, timeout} = network_ffi:open(fun() ->
            timer:sleep(120),
            {error, late_open_reply}
        end, elapsed_ms() + 30),
        timer:sleep(150),
        {messages, Messages} = process_info(self(), messages),
        [] = [Message || Message = {Reference, {error, late_open_reply}} <- Messages,
            is_reference(Reference)],
        nil
    end).

queued_open_deadline() ->
    network_ffi:with_command(fun() ->
        Caller = self(),
        {Resumer, Monitor} = spawn_monitor(fun() ->
            receive {suspend, Helper} ->
                true = erlang:suspend_process(Caller),
                Helper ! suspended,
                timer:sleep(150),
                erlang:resume_process(Caller)
            after 1000 -> error(caller_not_suspended)
            end
        end),
        try
            {error, timeout} = network_ffi:open(fun() ->
                Resumer ! {suspend, self()},
                receive suspended -> ok end,
                {error, queued_open_reply}
            end, elapsed_ms() + 100),
            receive {'DOWN', Monitor, process, Resumer, normal} -> nil
            after 1000 -> error(caller_resumer_not_stopped)
            end
        after
            exit(Resumer, kill),
            erlang:demonitor(Monitor, [flush])
        end
    end).

preparation_failure() ->
    network_ffi:with_command(fun() ->
        {error, Failure} = network_ffi:open(fun() ->
            httpc_adaptive_ffi:prepare_tls(<<"hex.invalid">>,
                fun() -> error(test_ca_load_failure) end)
        end, elapsed_ms() + 1000),
        {request_failed, _} = httpc_adaptive_ffi:normalise_error(Failure),
        {error, followup} = network_ffi:open(fun() ->
            {error, followup}
        end, elapsed_ms() + 1000),
        nil
    end).

early_connection_error(Kind) ->
    {_, _, RequestTimeout} = early_connection_budgets(Kind),
    with_early_port(fun(Port) ->
        httpc_adaptive_ffi:request_without_retry(
            <<"127.0.0.1">>, Port, false, <<"/">>, <<"GET">>, [], <<>>,
            RequestTimeout, ipv4, false,
            fun(Host, OpenPort, Options) ->
                {ok, Connection} = early_factory(Kind, Host, OpenPort, Options),
                assert_fresh_noproc(Connection),
                {ok, Connection}
            end)
    end).

early_archive_error(Kind) ->
    {Connection, _} = early_connection(Kind),
    try
        {error, _} = Error =
            archive_download_ffi:await_up(Connection, {milliseconds, 1000}, ipv4),
        Error
    after
        network_ffi:before_close(Connection),
        gun:flush(Connection)
    end.

early_connection(Kind) ->
    Reason = case Kind of
        refused -> {shutdown, econnrefused};
        timed_out -> {shutdown, etimedout}
    end,
    {ConnectTimeout, _, RequestTimeout} = early_connection_budgets(Kind),
    Connection = with_early_port(fun(Port) ->
        {ok, Pid} = network_ffi:open(fun() ->
            Options = network_ffi:gun_options(#{
                transport => tcp, protocols => [http], retry => 0,
                tcp_opts => [inet], domain_lookup_timeout => 500,
                connect_timeout => ConnectTimeout
            }),
            early_factory(Kind, {127, 0, 0, 1}, Port, Options)
        end, elapsed_ms() + RequestTimeout),
        Pid
    end),
    assert_fresh_noproc(Connection),
    {Connection, Reason}.

early_connection_budgets(refused) ->
    case os:type() of
        {win32, _} -> {5000, 7000, 10000};
        _ -> {500, 1000, 3000}
    end;
early_connection_budgets(timed_out) ->
    {500, 1000, 3000}.

assert_fresh_noproc(Connection) ->
    FreshMonitor = erlang:monitor(process, Connection),
    try
        {error, {down, noproc}} = gun:await_up(Connection, 1000, FreshMonitor)
    after erlang:demonitor(FreshMonitor, [flush])
    end.

with_early_port(Action) ->
    {ok, _} = application:ensure_all_started(gun),
    {ok, Listener} = gen_tcp:listen(0,
        [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
    try
        {ok, Port} = inet:port(Listener),
        ok = gen_tcp:close(Listener),
        Action(Port)
    after gen_tcp:close(Listener)
    end.

early_factory(refused, Host, Port, Options) ->
    {ConnectTimeout, ExitTimeout, _} = early_connection_budgets(refused),
    GunOptions = case os:type() of
        {win32, _} -> Options#{connect_timeout => ConnectTimeout};
        _ -> Options
    end,
    {ok, Pid} = gun:open(Host, Port, GunOptions),
    wait_early_exit(Pid, erlang:monitor(process, Pid), ExitTimeout);
early_factory(timed_out, _, _, Options) ->
    #{event_handler := {network_events_ffi, EventState}} = Options,
    {Pid, Monitor} = spawn_monitor(fun() ->
        network_events_ffi:init(#{}, EventState),
        exit({shutdown, etimedout})
    end),
    wait_early_exit(Pid, Monitor).

wait_early_exit(Pid, Monitor) ->
    wait_early_exit(Pid, Monitor, 1000).

wait_early_exit(Pid, Monitor, Timeout) ->
    try
        receive {'DOWN', Monitor, process, Pid, _} -> {ok, Pid}
        after Timeout -> error(early_connection_did_not_exit)
        end
    after
        CleanupMonitor = erlang:monitor(process, Pid),
        exit(Pid, kill),
        try
            receive {'DOWN', CleanupMonitor, process, Pid, _} -> ok
            after 1000 -> error(early_connection_cleanup_unconfirmed)
            end
        after
            erlang:demonitor(CleanupMonitor, [flush]),
            erlang:demonitor(Monitor, [flush])
        end
    end.

delayed_guardian_reply() ->
    network_ffi:with_command(fun() ->
        {Connection, Reason} = early_connection(timed_out),
        Guardian = erlang:get({network_ffi, guardian}),
        true = erlang:suspend_process(Guardian),
        Outcome = try
            Started = elapsed_ms(),
            {error, _} = Result =
                archive_download_ffi:await_up(Connection, {milliseconds, 40}, ipv4),
            true = elapsed_ms() - Started < 500,
            Result
        after erlang:resume_process(Guardian)
        end,
        Monitor = erlang:monitor(process, Connection),
        try
            {error, {down, Reason}} = network_ffi:await_up(Connection, 1000, Monitor),
            network_ffi:before_close(Connection),
            {messages, Messages} = process_info(self(), messages),
            [] = [Message || Message = {ReplyReference, ReplyReason} <- Messages,
                is_reference(ReplyReference), ReplyReason =:= Reason],
            Outcome
        after
            erlang:demonitor(Monitor, [flush]),
            gun:flush(Connection)
        end
    end).

pending_down_waiter() ->
    network_ffi:with_command(fun() ->
        {ok, Connection} = network_ffi:open(fun() ->
            #{event_handler := {network_events_ffi, EventState}} =
                network_ffi:gun_options(#{transport => tcp}),
            Factory = self(),
            Ready = make_ref(),
            {Pid, ChildMonitor} = spawn_monitor(fun() ->
                network_events_ffi:init(#{}, EventState),
                Factory ! {Ready, self(), ready},
                receive never -> ok end
            end),
            try
                receive
                    {Ready, Pid, ready} -> {ok, Pid};
                    {'DOWN', ChildMonitor, process, Pid, InitFailure} ->
                        error({pending_connection_init_failed, InitFailure})
                after 1000 -> error(pending_connection_ready_timeout)
                end
            catch
                Class:Failure:Stack ->
                    exit(Pid, kill),
                    wait_early_exit(Pid, erlang:monitor(process, Pid)),
                    erlang:raise(Class, Failure, Stack)
            after erlang:demonitor(ChildMonitor, [flush])
            end
        end, elapsed_ms() + 3000),
        Monitor = erlang:monitor(process, Connection),
        Reply = erlang:alias(),
        Reference = make_ref(),
        Reason = {shutdown, econnrefused},
        try
            Guardian = erlang:get({network_ffi, guardian}),
            Guardian ! {connection_down, self(), Reply, Reference, Connection},
            network_ffi:before_close(Connection),
            exit(Connection, Reason),
            receive {Reference, Reason} -> nil
            after 1000 -> error(pending_down_waiter_not_released)
            end
        after
            erlang:unalias(Reply),
            exit(Connection, kill),
            wait_early_exit(Connection, Monitor),
            gun:flush(Connection)
        end
    end).

record_worker(State, Index) ->
    ets:insert(State, {{process, {worker, Index}}, self()}),
    nil.

admit(State, Index) ->
    record_worker(State, Index),
    Active = increment(State, active),
    record_maximum(State, Active),
    Admitted = increment(State, admitted),
    case Admitted of
        4 ->
            lists:foreach(fun({{process, {worker, _}}, Pid}) -> Pid ! admitted;
                (_) -> ok end, ets:tab2list(State));
        _ -> ok
    end,
    case Admitted =< 4 of
        true -> receive admitted -> ok after 1000 -> error(admission_timeout) end;
        false -> ok
    end.

record_maximum(State, Value) ->
    Previous = count(State, maximum),
    case Value > Previous of
        false -> ok;
        true ->
            case ets:select_replace(State, [
                {{maximum, Previous}, [], [{{maximum, Value}}]}
            ]) of
                1 -> ok;
                0 -> record_maximum(State, Value)
            end
    end.

work(State, Index, Crash) ->
    admit(State, Index),
    try
        timer:sleep((4 - Index rem 4) * 15),
        case Crash of true -> error(test_worker_crash); false -> Index end
    after ets:update_counter(State, active, -1)
    end.

blocked(State, Index) ->
    admit(State, Index),
    receive never -> Index end.

workers_stopped(State) ->
    lists:all(fun({{process, {worker, _}}, Pid}) -> not is_process_alive(Pid);
        (_) -> true end, ets:tab2list(State)).

kill_caller(State, Run) ->
    {Caller, Monitor} = spawn_monitor(fun() ->
        httpc_adaptive_ffi:select_ipv4(),
        Run()
    end),
    ets:insert(State, {{process, caller}, Caller}),
    try
        wait(fun() -> count(State, admitted) =:= 4 orelse
            count(State, calls) =:= 4 end, 2000),
        exit(Caller, kill),
        receive {'DOWN', Monitor, process, Caller, killed} -> ok
        after 1000 -> error(caller_not_stopped)
        end,
        wait(fun() -> workers_stopped(State) end, 1000),
        wait(fun() -> owned_stopped(State) end, 1500),
        case ets:lookup(State, before) of
            [] -> ok;
            [{before, Before}] ->
                wait(fun() -> connection_pids() -- Before =:= []
                    andalso tls_processes() -- ets:lookup_element(State, before_tls, 2) =:= []
                end, 1500)
        end,
        nil
    after erlang:demonitor(Monitor, [flush])
    end.

with_peer(Tls, Action) ->
    {ok, _} = application:ensure_all_started(gun),
    with_state(fun(State) ->
        {ok, Listener} = gen_tcp:listen(0,
            [binary, {active, false}, {ip, {127, 0, 0, 1}}]),
        {ok, Port} = inet:port(Listener),
        Before = connection_pids(),
        ets:insert(State, {before, Before}),
        ets:insert(State, {before_tls, tls_processes()}),
        Acceptor = spawn(fun() -> accept(State, Listener, Tls) end),
        ets:insert(State, {{process, acceptor}, Acceptor}),
        Scheme = case Tls of true -> <<"https">>; false -> <<"http">> end,
        httpc_adaptive_ffi:select_ipv4(),
        try
            Action(State, <<Scheme/binary, "://127.0.0.1:",
                (integer_to_binary(Port))/binary, "/">>)
        after gen_tcp:close(Listener), httpc_adaptive_test_ffi:reset()
        end
    end).

accept(State, Listener, Tls) ->
    case gen_tcp:accept(Listener, 1000) of
        {ok, Socket} ->
            Handler = spawn(fun() ->
                receive {socket, Socket} -> serve(State, Socket, Tls) end
            end),
            ets:insert(State, {{process, {server, Handler}}, Handler}),
            ok = gen_tcp:controlling_process(Socket, Handler),
            Handler ! {socket, Socket},
            accept(State, Listener, Tls);
        {error, timeout} -> accept(State, Listener, Tls);
        {error, closed} -> ok
    end.

serve(State, Socket, Tls) ->
    try
        case gen_tcp:recv(Socket, 0, 2000) of
            {ok, _} ->
                increment(State, calls),
                record_network_processes(State),
                case Tls of
                    true -> ok;
                    false ->
                        ok = gen_tcp:send(Socket,
                            <<"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na">>)
                end,
                read_until_closed(Socket),
                increment(State, closed);
            {error, closed} -> ok
        end
    after gen_tcp:close(Socket)
    end.

read_until_closed(Socket) ->
    case gen_tcp:recv(Socket, 0, 3000) of
        {ok, _TlsRecord} -> read_until_closed(Socket);
        {error, closed} -> ok;
        {error, econnreset} -> ok;
        {error, econnaborted} -> ok;
        Other -> error({peer_not_closed, Other})
    end.

record_network_processes(State) ->
    lists:foreach(fun(Pid) ->
        case process_info(Pid, current_function) of
            {current_function, {network_ffi, _, _}} ->
                ets:insert(State, {{owned, Pid}, true});
            _ -> ok
        end
    end, processes()).

assert_drained(State) ->
    [] = connection_pids() -- ets:lookup_element(State, before, 2),
    [] = tls_processes() -- ets:lookup_element(State, before_tls, 2),
    true = owned_stopped(State),
    true = workers_stopped(State),
    Calls = count(State, calls),
    wait(fun() -> count(State, closed) =:= Calls end, 1500),
    timer:sleep(100),
    Calls = count(State, calls),
    nil.

owned_stopped(State) ->
    lists:all(fun({{owned, Pid}, true}) -> not is_process_alive(Pid);
        (_) -> true end, ets:tab2list(State)).

interrupt_http(State, Kind) ->
    Interrupter = spawn(fun() ->
        wait(fun() -> count(State, calls) >= 4 end, 2000),
        Target = case Kind of
            worker -> ets:lookup_element(State, {process, {worker, 2}}, 2);
            helper ->
                [Helper | _] = [Pid || Pid <- processes(),
                    process_info(Pid, current_function) =:=
                        {current_function, {network_ffi, forward_lifecycle, 5}}],
                Helper;
            sender ->
                [Connection | _] =
                    connection_pids() -- ets:lookup_element(State, before, 2),
                Connection
        end,
        ets:insert(State, {{owned, Target}, true}),
        exit(Target, kill),
        ets:insert(State, {interrupted, true})
    end),
    ets:insert(State, {{process, interrupter}, Interrupter}),
    nil.

connection_pids() ->
    [Pid || {_, Pid, _, _} <- supervisor:which_children(gun_conns_sup),
        is_pid(Pid), is_process_alive(Pid)].

tls_processes() ->
    [Pid || Pid <- processes(), is_tls_process(Pid)].

is_tls_process(Pid) ->
    case process_info(Pid, dictionary) of
        {dictionary, Dictionary} ->
            case proplists:get_value('$initial_call', Dictionary) of
                {ssl_gen_statem, _, _} -> true;
                {tls_sender, _, _} -> true;
                {tls_connection, _, _} -> true;
                {tls_connection_1_3, _, _} -> true;
                _ -> false
            end;
        undefined -> false
    end.

wait(Check, Remaining) ->
    case Check() of
        true -> ok;
        false when Remaining > 0 -> timer:sleep(5), wait(Check, Remaining - 5);
        false -> error(network_test_wait_timeout)
    end.
