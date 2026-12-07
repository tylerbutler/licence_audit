-module(source_archive_test_ffi).
-export([with_tar_gz/2, large_binary/0, with_inflation_count/1, gunzip/1,
    gzip/1, corrupt_crc/1, with_inflate_stats/1, incompressible_binary/0,
    with_non_regular_tar_gz/4, sparse_tar/1, with_tar_read_count/1,
    global_pax_tar/1, with_tar_extractions/1, with_download_count/2,
    with_archive_downloads/2]).

%% Gleam core has no tar writer or OTP call-count tracing. Generate binary
%% archive fixtures and count real inflations, not calls to an injected reader;
%% try/after removes files and tracing even when an assertion raises.
gunzip(Bytes) ->
    zlib:gunzip(Bytes).

with_inflation_count(Check) ->
    {module, zlib} = code:ensure_loaded(zlib),
    Session = trace:session_create(?MODULE, self(), []),
    1 = trace:function(Session, {zlib, inflateInit, 3}, true, [local, call_count]),
    1 = trace:process(Session, self(), true, [call]),
    try
        Result = Check(),
        {call_count, Count} = trace:info(Session, {zlib, inflateInit, 3}, call_count),
        {Result, Count}
    after
        trace:session_destroy(Session)
    end.

gzip(Bytes) ->
    zlib:gzip(Bytes).

corrupt_crc(Bytes) ->
    Offset = byte_size(Bytes) - 8,
    <<Prefix:Offset/binary, Byte, Rest/binary>> = Bytes,
    <<Prefix/binary, (Byte bxor 255), Rest/binary>>.

with_inflate_stats(Check) ->
    {module, zlib} = code:ensure_loaded(zlib),
    Session = trace:session_create(?MODULE, self(), []),
    Functions = [{zlib, safeInflate, 2}, {zlib, close, 1}],
    [1 = trace:function(Session, Function, true, [local, call_count])
        || Function <- Functions],
    1 = trace:process(Session, self(), true, [call]),
    try
        Result = Check(),
        [{call_count, Inflations}, {call_count, Closes}] =
            [trace:info(Session, Function, call_count) || Function <- Functions],
        {Result, Inflations, Closes}
    after
        trace:session_destroy(Session)
    end.

large_binary() ->
    binary:copy(<<0>>, 8 * 1024 * 1024).

incompressible_binary() ->
    crypto:strong_rand_bytes(32768).

with_tar_read_count(Check) ->
    {module, erl_tar} = code:ensure_loaded(erl_tar),
    Session = trace:session_create(?MODULE, self(), []),
    Functions = [{erl_tar, table, 2}, {erl_tar, extract, 2}],
    [1 = trace:function(Session, Function, true, [local, call_count])
        || Function <- Functions],
    1 = trace:process(Session, self(), true, [call]),
    try
        Result = Check(),
        [{call_count, Tables}, {call_count, Extracts}] =
            [trace:info(Session, Function, call_count) || Function <- Functions],
        {Result, Tables + Extracts}
    after
        trace:session_destroy(Session)
    end.

%% One caller-owned row, shared by closure rather than process dictionary:
%% network workers count attempts atomically, including typed fetch failures.
%% Check must join its workers before returning; the callback must not escape.
with_download_count(Fetch, Check) ->
    Table = ets:new(?MODULE, [set, public]),
    try
        true = ets:insert(Table, {calls, 0}),
        Counted = fun() ->
            ets:update_counter(Table, calls, 1),
            Fetch()
        end,
        Result = Check(Counted),
        [{calls, Count}] = ets:lookup(Table, calls),
        {Result, Count}
    after
        ets:delete(Table)
    end.

%% Real loopback HTTP, not an injected fetch counter. Serve repeated connections
%% so duplicate downloads remain observable instead of hanging on request two.
%% Check must join all network workers before returning. No shared HTTP state
%% or tracing is changed. One server owns at most one accepted socket at a time.
with_archive_downloads(Bytes, Check) when is_binary(Bytes) ->
    {ok, _} = application:ensure_all_started(gun),
    {ok, Listener} = gen_tcp:listen(0, [
        binary, {active, false}, {ip, {127, 0, 0, 1}},
        {backlog, 16}, {send_timeout, 5000}, {send_timeout_close, true}
    ]),
    try
        {ok, Port} = inet:port(Listener),
        Owner = self(),
        Ref = make_ref(),
        Header = [
            <<"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n",
                "Connection: close\r\nContent-Length: ">>,
            integer_to_binary(byte_size(Bytes)), <<"\r\n\r\n">>
        ],
        {Server, Monitor} = spawn_monitor(fun() ->
            archive_download_server(Listener, [Header, Bytes], Owner, Ref, 0, 0)
        end),
        try
            Url = <<"http://127.0.0.1:", (integer_to_binary(Port))/binary, "/">>,
            Result = Check(Url),
            ok = gen_tcp:close(Listener),
            Count = receive
                {Ref, Served} -> Served;
                {'DOWN', Monitor, process, Server, Reason} ->
                    error({archive_download_server_failed, Reason})
            after 5000 ->
                error(archive_download_server_timeout)
            end,
            receive
                {'DOWN', Monitor, process, Server, normal} -> ok;
                {'DOWN', Monitor, process, Server, ExitReason} ->
                    error({archive_download_server_failed, ExitReason})
            after 5000 ->
                error(archive_download_server_timeout)
            end,
            {Result, Count}
        after
            gen_tcp:close(Listener),
            stop_archive_download_server(Server, Monitor, Ref)
        end
    after
        gen_tcp:close(Listener)
    end.

archive_download_server(Listener, Response, Owner, Ref, Count, Accepted) ->
    case gen_tcp:accept(Listener, 5000) of
        {ok, Socket} ->
            Served = try
                true = Accepted < 128,
                Deadline = erlang:monotonic_time(millisecond) + 5000,
                case receive_archive_request(Socket, <<>>, Deadline) of
                    request ->
                        %% A fixed ceiling prevents accidental unbounded retries.
                        true = Count < 64,
                        ok = gen_tcp:send(Socket, Response),
                        1;
                    closed -> 0
                end
            after
                gen_tcp:close(Socket)
            end,
            archive_download_server(Listener, Response, Owner, Ref,
                Count + Served, Accepted + 1);
        {error, timeout} ->
            archive_download_server(Listener, Response, Owner, Ref, Count, Accepted);
        {error, closed} ->
            Owner ! {Ref, Count};
        {error, Reason} ->
            error({archive_download_accept_failed, Reason})
    end.

%% Bound both aggregate headers (16 KiB) and total read time, including partial
%% TCP reads. Empty probe connections are not HTTP requests and do not count.
receive_archive_request(Socket, Received, Deadline) ->
    case binary:match(Received, <<"\r\n\r\n">>) of
        {_Offset, 4} ->
            <<"GET ", _/binary>> = Received,
            request;
        nomatch ->
            Remaining = Deadline - erlang:monotonic_time(millisecond),
            case Remaining > 0 of
                false -> error(archive_download_request_timeout);
                true ->
                    case gen_tcp:recv(Socket, 0, Remaining) of
                        {ok, Chunk} when byte_size(Received) + byte_size(Chunk) =< 16384 ->
                            receive_archive_request(Socket,
                                <<Received/binary, Chunk/binary>>, Deadline);
                        {ok, _Chunk} -> error(archive_download_request_too_large);
                        {error, Reason} when Received =:= <<>>,
                                (Reason =:= closed orelse Reason =:= econnreset) ->
                            closed;
                        {error, Reason} ->
                            error({archive_download_request_failed, Reason})
                    end
            end
    end.

stop_archive_download_server(Server, Monitor, Ref) ->
    erlang:demonitor(Monitor, [flush]),
    StopMonitor = erlang:monitor(process, Server),
    exit(Server, kill),
    receive
        {'DOWN', StopMonitor, process, Server, _} -> ok
    after 1000 ->
        error(archive_download_server_not_stopped)
    end,
    %% Also discard a count reply racing an assertion or shutdown timeout.
    receive {Ref, _} -> ok after 0 -> ok end.

%% Observe actual OTP results before production filtering/remapping. Retain
%% only filenames and byte sizes, never the extracted (possibly large) bodies.
%% Trace only the calling process in a private OTP 28+ session, not the VM.
with_tar_extractions(Check) ->
    {module, erl_tar} = code:ensure_loaded(erl_tar),
    Owner = self(),
    {Tracer, Monitor} = spawn_monitor(fun() ->
        OwnerMonitor = erlang:monitor(process, Owner),
        collect_tar_extractions([], none, OwnerMonitor)
    end),
    Ref = make_ref(),
    try
        Session = trace:session_create(?MODULE, Tracer, []),
        try
            1 = trace:function(Session, {erl_tar, extract, 2},
                [{'_', [], [{return_trace}]}], [local]),
            1 = trace:process(Session, self(), true, [call]),
            Result = Check(),
            1 = trace:process(Session, self(), false, [call]),
            Tracer ! {collect, Ref, self(), Session, self()},
            receive
                {Ref, Extractions} -> {Result, Extractions};
                {'DOWN', Monitor, process, Tracer, Reason} ->
                    error({tar_trace_collector_failed, Reason})
            after 5000 ->
                error(tar_trace_collection_timeout)
            end
        after
            trace:session_destroy(Session)
        end
    after
        stop_tar_trace_collector(Tracer, Monitor, Ref)
    end.

collect_tar_extractions(Extractions, Pending, OwnerMonitor) ->
    receive
        {trace, _Pid, call, {erl_tar, extract, _Arguments}} ->
            collect_tar_extractions(Extractions, Pending, OwnerMonitor);
        {trace, _Pid, return_from, {erl_tar, extract, 2}, Result} ->
            Summary = tar_extraction_summary(Result),
            collect_tar_extractions([Summary | Extractions], Pending, OwnerMonitor);
        {collect, Ref, Owner, Session, Tracee} when Pending =:= none ->
            Delivered = trace:delivered(Session, Tracee),
            collect_tar_extractions(Extractions,
                {Ref, Owner, Delivered, Tracee}, OwnerMonitor);
        {trace_delivered, Tracee, Delivered} ->
            {Ref, Owner, Delivered, Tracee} = Pending,
            Owner ! {Ref, lists:reverse(Extractions)},
            collect_tar_extractions([], none, OwnerMonitor);
        {'DOWN', OwnerMonitor, process, _Owner, _Reason} ->
            ok
    end.

tar_extraction_summary({ok, Files}) ->
    {ok, lists:map(fun tar_extraction_file/1, Files)};
tar_extraction_summary({error, Reason}) ->
    {error, unicode:characters_to_binary(io_lib:format("~p", [Reason]))}.

tar_extraction_file({Name, Contents}) when is_binary(Contents) ->
    Path = unicode:characters_to_binary(Name),
    true = is_binary(Path),
    {Path, byte_size(Contents)}.

stop_tar_trace_collector(Tracer, Monitor, Ref) ->
    erlang:demonitor(Monitor, [flush]),
    StopMonitor = erlang:monitor(process, Tracer),
    exit(Tracer, kill),
    receive
        {'DOWN', StopMonitor, process, Tracer, _} -> ok
    after 1000 ->
        error(tar_trace_collector_not_stopped)
    end,
    %% A reply racing the collection timeout must not remain in the caller.
    receive {Ref, _} -> ok after 0 -> ok end.

%% Only 32 KiB logical size: a regression can never request a huge allocation.
%% Root metadata and LICENSE precede an unselected sparse assets member.
sparse_tar(Encoding) ->
    Sparse = case Encoding of
        gnu_sparse -> old_sparse_member(false);
        gnu_sparse_extended -> old_sparse_member(true);
        {pax_sparse, Key} -> pax_sparse_member($x, Key);
        {global_pax_sparse, Key} -> pax_sparse_member($g, Key)
    end,
    iolist_to_binary([
        fixture_member(<<"gleam.toml">>, $0, <<"metadata">>),
        fixture_member(<<"LICENSE">>, $0, <<"licence">>),
        Sparse,
        <<0:8192>>
    ]).

old_sparse_member(Extended) ->
    Offset = fixture_octal(32767),
    Length = fixture_octal(1),
    RealSize = fixture_octal(32768),
    Flag = case Extended of true -> 1; false -> 0 end,
    SparseFields = <<Offset/binary, Length/binary, 0:576, Flag,
        RealSize/binary, 0:136>>,
    Extension = case Extended of
        true -> <<0:4096>>;
        false -> <<>>
    end,
    [fixture_header(<<"assets/sparse.bin">>, $S, 1, SparseFields),
        Extension, <<"x", 0:4088>>].

pax_sparse_member(Type, Key) ->
    %% Valid length-prefixed records exercise keys from old pax maps and GNU 1.0.
    Attribute = <<Key/binary, "=32768\n">>,
    Size0 = byte_size(Attribute) + 2,
    Size1 = byte_size(integer_to_binary(Size0)) + 1 + byte_size(Attribute),
    Size = byte_size(integer_to_binary(Size1)) + 1 + byte_size(Attribute),
    Record = <<(integer_to_binary(Size))/binary, " ", Attribute/binary>>,
    [fixture_member(<<"PaxHeaders/sparse">>, Type, Record),
        fixture_member(<<"assets/sparse.bin">>, $0, <<"x">>)].

global_pax_tar(Record) ->
    iolist_to_binary([
        fixture_member(<<"GlobalPaxHeader">>, $g, Record),
        fixture_member(<<"gleam.toml">>, $0, <<"metadata">>),
        fixture_member(<<"LICENSE">>, $0, <<"licence">>),
        <<0:8192>>
    ]).

fixture_member(Name, Type, Contents) ->
    Size = byte_size(Contents),
    Padding = (512 - Size rem 512) rem 512,
    [fixture_header(Name, Type, Size, <<0:1008>>),
        Contents, <<0:Padding/unit:8>>].

fixture_octal(Size) ->
    iolist_to_binary([io_lib:format("~11.8.0B", [Size]), 0]).

fixture_header(Name, Type, Size, SparseFields) ->
    SizeField = fixture_octal(Size),
    Prefix = <<Name/binary, 0:(100-byte_size(Name))/unit:8,
        "0000644", 0, "0000000", 0, "0000000", 0,
        SizeField/binary, "00000000000", 0>>,
    Suffix = <<Type, 0:800, "ustar  ", 0, 0:968, SparseFields/binary>>,
    Blank = <<Prefix/binary, "        ", Suffix/binary>>,
    Sum = lists:sum(binary_to_list(Blank)),
    Checksum = iolist_to_binary(io_lib:format("~6.8.0B", [Sum])),
    <<Prefix/binary, Checksum/binary, 0, 32, Suffix/binary>>.

%% Retag an empty, short ASCII fixture member rather than creating real symlinks
%% (which require privileges on Windows). The remaining archive is unchanged.
with_non_regular_tar_gz(Name, Kind, Entries, Check) ->
    with_tar_gz([{Name, <<>>} | Entries], fun(Bytes) ->
        <<Header:512/binary, Tail/binary>> = zlib:gunzip(Bytes),
        <<StoredName:100/binary, _/binary>> = Header,
        Name = hd(binary:split(StoredName, <<0>>)),
        {Type, Link} = case Kind of
            directory -> {$5, <<0:800>>};
            symlink -> {$2, <<"target", 0:752>>}
        end,
        <<Prefix:148/binary, _Checksum:8/binary, _Type, _Link:100/binary,
            Suffix/binary>> = Header,
        Blank = <<Prefix/binary, "        ", Type, Link/binary, Suffix/binary>>,
        Sum = lists:sum(binary_to_list(Blank)),
        Checksum = iolist_to_binary(io_lib:format("~6.8.0B", [Sum])),
        Updated = <<Prefix/binary, Checksum/binary, 0, 32, Type, Link/binary,
            Suffix/binary, Tail/binary>>,
        Check(zlib:gzip(Updated))
    end).

with_tar_gz(Entries, Check) ->
    Path = filename:join("build/tmp/source_archive_test",
        os:getpid() ++ "-" ++ integer_to_list(erlang:unique_integer([positive])) ++ ".tar.gz"),
    ok = filelib:ensure_dir(Path),
    ok = erl_tar:create(Path, [
        {unicode:characters_to_list(Name), Contents} || {Name, Contents} <- Entries
    ], [compressed, {mtime, 0}, {atime, 0}, {ctime, 0}, {uid, 0}, {gid, 0}]),
    try
        {ok, Bytes} = file:read_file(Path),
        Check(Bytes)
    after
        ok = file:delete(Path)
    end.
