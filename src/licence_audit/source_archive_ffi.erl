-module(source_archive_ffi).
-export([
    extract_tar/2,
    extract_tar_gz/2,
    extract_tar_selected/3,
    extract_tar_gz_selected/3,
    extract_root_file_tar_gz/3,
    prepare_tar/2
]).

-define(INFLATE_INPUT_BYTES, 16384).

%% Gleam core has no tar/gzip reader. OTP extracts in memory, avoiding disk paths
%% from untrusted archives; selected reads load only matching regular files and
%% share one inflated tar across inventory and extraction.
extract_tar(Data, Limit) when is_binary(Data) ->
    with_plain_tar(Data, Limit, fun(Tar) -> extract(Tar, []) end);
extract_tar(_Data, _Limit) ->
    {error, invalid_archive}.

extract_tar_gz(Data, Limit) when is_binary(Data) ->
    with_tar(Data, Limit, fun(Tar) -> extract(Tar, []) end);
extract_tar_gz(_Data, _Limit) ->
    {error, invalid_archive}.

extract_tar_selected(Data, Select, Limit) when is_binary(Data) ->
    with_plain_tar(Data, Limit, fun(Tar) -> extract_selected(Tar, [], Select) end);
extract_tar_selected(_Data, _Select, _Limit) ->
    {error, invalid_archive}.

extract_tar_gz_selected(Data, Select, Limit) when is_binary(Data) ->
    with_tar(Data, Limit, fun(Tar) -> extract_selected(Tar, [], Select) end);
extract_tar_gz_selected(_Data, _Select, _Limit) ->
    {error, invalid_archive}.

with_plain_tar(Data, Limit, Read) ->
    case checked_plain_tar(Data, Limit) of
        {ok, Tar} -> Read(Tar);
        Error -> Error
    end.

with_tar(Data, Limit, Read) ->
    case prepare_tar(Data, Limit) of
        {ok, Tar} -> Read(Tar);
        Error -> Error
    end.

%% safeInflate bounds each output allocation; inflateEnd checks the gzip trailer
%% even when safeInflate says it has finished consuming the supplied input.
prepare_tar(<<16#1f, 16#8b, _/binary>> = Data, Limit)
        when is_integer(Limit), Limit >= 0 ->
    Zlib = zlib:open(),
    try
        ok = zlib:inflateInit(Zlib, 31, reset),
        case inflate_input(Zlib, Data, Limit, 0, []) of
            {ok, Chunks} ->
                ok = zlib:inflateEnd(Zlib),
                checked_plain_tar(iolist_to_binary(lists:reverse(Chunks)), Limit);
            Error -> Error
        end
    catch
        error:data_error -> {error, invalid_archive}
    after
        zlib:close(Zlib)
    end;
prepare_tar(Data, Limit) when is_binary(Data), is_integer(Limit), Limit >= 0 ->
    checked_plain_tar(Data, Limit);
prepare_tar(_Data, _Limit) ->
    {error, invalid_archive}.

checked_plain_tar(Data, Limit) when byte_size(Data) =< Limit ->
    case preflight_tar(Data) of
        ok -> {ok, Data};
        Error -> Error
    end;
checked_plain_tar(_Data, _Limit) ->
    {error, invalid_archive}.

%% OTP table/2 also reads sparse holes while skipping members, before returning
%% an inventory. A physical-byte limit cannot bound those logical allocations.
%% Reject sparse encodings before *any* OTP tar call, including unselected files.
%% This is only a structural walk: OTP still validates checksums, names and EOF.
%% Short input remains preparation-compatible (OTP rejects it when read).
preflight_tar(Data) when byte_size(Data) < 512 ->
    ok;
preflight_tar(<<0:4096, _/binary>>) ->
    ok;
preflight_tar(<<Header:512/binary, Rest/binary>>) ->
    <<_:124/binary, SizeField:12/binary, _:20/binary, Type, _/binary>> = Header,
    case Type of
        $S -> {error, invalid_archive};
        _ ->
            case tar_size(SizeField) of
                {ok, StoredSize} ->
                    %% OTP treats links and directories as header-only even
                    %% when their stored size is nonzero. Pax size overrides
                    %% change metadata, not OTP's physical reader/skip size.
                    Size = case Type of
                        $1 -> 0;
                        $2 -> 0;
                        $5 -> 0;
                        _ -> StoredSize
                    end,
                    PaddedSize = ((Size + 511) div 512) * 512,
                    case byte_size(Rest) >= PaddedSize of
                        true ->
                            <<Payload:Size/binary, _:(PaddedSize-Size)/binary,
                                Tail/binary>> = Rest,
                            case preflight_pax(Type, Payload) of
                                ok -> preflight_tar(Tail);
                                Error -> Error
                            end;
                        false -> {error, invalid_archive}
                    end;
                Error -> Error
            end
    end.

%% Fixed-width sizes only; no integer or buffer proportional to a logical size.
tar_size(<<1:1, 0:1, Size:94>>) ->
    {ok, Size};
tar_size(<<1:1, _/bitstring>>) ->
    {error, invalid_archive};
tar_size(Field) ->
    tar_octal(Field, 0).

tar_octal(<<>>, Size) ->
    {ok, Size};
tar_octal(<<C, Rest/binary>>, Size) when C =:= 0; C =:= 32 ->
    tar_octal(Rest, Size);
tar_octal(<<C, Rest/binary>>, Size) when C >= $0, C =< $7 ->
    tar_octal(Rest, (Size bsl 3) bor (C - $0));
tar_octal(_Field, _Size) ->
    {error, invalid_archive}.

preflight_pax($g, Payload) ->
    preflight_global_pax(Payload);
preflight_pax($x, Payload) ->
    preflight_pax_records(Payload);
preflight_pax(_Type, _Payload) ->
    ok.

%% Follow OTP's newline/key parsing rather than trusting the pax length prefix:
%% even a false record length must not conceal a key OTP would recognize.
preflight_pax_records(<<>>) ->
    ok;
preflight_pax_records(Payload) ->
    case binary:split(Payload, <<"\n">>) of
        [Record, Rest] ->
            case binary:split(Record, <<" ">>, [trim_all]) of
                [_Length, Attribute] ->
                    case binary:split(Attribute, <<"=">>) of
                        [<<"GNU.sparse.", _/binary>>, _Value] ->
                            {error, invalid_archive};
                        [_Key, _Value] -> preflight_pax_records(Rest);
                        _ -> {error, invalid_archive}
                    end;
                _ -> {error, invalid_archive}
            end;
        _ -> {error, invalid_archive}
    end.

%% OTP ignores global attributes. Use their declared record boundaries so
%% newlines in values are not mistaken for records or sparse keys.
preflight_global_pax(<<>>) ->
    ok;
preflight_global_pax(Payload) ->
    global_pax_length(Payload, byte_size(Payload), 0, 0).

%% Bound the accumulator by available bytes before slicing; even a malicious
%% decimal length never creates an integer or allocation of its declared size.
global_pax_length(<<C, Rest/binary>>, Available, Length, Digits)
        when C >= $0, C =< $9 ->
    Next = Length * 10 + C - $0,
    case Next =< Available of
        true -> global_pax_length(Rest, Available, Next, Digits + 1);
        false -> {error, invalid_archive}
    end;
global_pax_length(<<32, Rest/binary>>, _Available, Length, Digits)
        when Digits > 0, Length > Digits + 1 ->
    BodySize = Length - Digits - 1,
    case byte_size(Rest) >= BodySize of
        true ->
            <<Attribute:(BodySize-1)/binary, Last, Tail/binary>> = Rest,
            case {Last, binary:split(Attribute, <<"=">>)} of
                {10, [<<"GNU.sparse.", _/binary>>, _Value]} ->
                    {error, invalid_archive};
                {10, [Key, _Value]} when Key =/= <<>> ->
                    preflight_global_pax(Tail);
                _ -> {error, invalid_archive}
            end;
        false -> {error, invalid_archive}
    end;
global_pax_length(_Payload, _Available, _Length, _Digits) ->
    {error, invalid_archive}.

inflate_input(_Zlib, <<>>, _Limit, _Size, Chunks) ->
    {ok, Chunks};
inflate_input(Zlib, Data, Limit, Size, Chunks) ->
    Length = min(byte_size(Data), ?INFLATE_INPUT_BYTES),
    <<Input:Length/binary, Rest/binary>> = Data,
    case inflate_output(Zlib, Input, Limit, Size, Chunks) of
        {ok, NewSize, NewChunks} ->
            inflate_input(Zlib, Rest, Limit, NewSize, NewChunks);
        Error -> Error
    end.

inflate_output(Zlib, Input, Limit, Size, Chunks) ->
    {Status, Output} = zlib:safeInflate(Zlib, Input),
    NewSize = Size + iolist_size(Output),
    case NewSize =< Limit of
        false -> {error, invalid_archive};
        true ->
            NewChunks = [Output | Chunks],
            case Status of
                continue -> inflate_output(Zlib, <<>>, Limit, NewSize, NewChunks);
                finished -> {ok, NewSize, NewChunks}
            end
    end.

extract_selected(Data, Options, Select) ->
    case table(Data, Options) of
        {ok, Paths} ->
            Selected = Select(Paths),
            Names = [unicode:characters_to_list(Path) || {Path, _OutputPath} <- Selected],
            case extract(Data, [{files, Names} | Options]) of
                {ok, Files} ->
                    OutputPaths = maps:from_list(Selected),
                    {ok, lists:keysort(1, [
                        {maps:get(Path, OutputPaths), Contents}
                     || {Path, Contents} <- Files
                    ])};
                Error -> Error
            end;
        Error -> Error
    end.

table(Data, Options) ->
    try erl_tar:table({binary, Data}, [verbose | Options]) of
        {ok, Entries} ->
            {ok, [
                unicode:characters_to_binary(Path)
             || {Path, regular, _Size, _Time, _Mode, _Uid, _Gid} <- Entries
            ]};
        {error, _Reason} -> {error, invalid_archive}
    catch
        _:_ -> {error, invalid_archive}
    end.

extract_root_file_tar_gz(Data, Filename, Limit)
        when is_binary(Data), is_binary(Filename) ->
    with_tar(Data, Limit, fun(Tar) -> extract_root_file(Tar, Filename) end);
extract_root_file_tar_gz(_Data, _Filename, _Limit) ->
    {error, invalid_archive}.

extract_root_file(Data, Filename) ->
    try table(Data, []) of
        {ok, Paths} ->
            case root_file(Paths, Filename) of
                {ok, Path} ->
                    case extract(Data, [{files, [unicode:characters_to_list(Path)]}]) of
                        {ok, [{_Path, Contents}]} -> {ok, Contents};
                        _ -> {error, invalid_archive}
                    end;
                error ->
                    {error, missing_root_file}
            end;
        Error -> Error
    catch
        _:_ -> {error, invalid_archive}
    end.

root_file(Paths, Filename) ->
    %% Keep the original member name for extraction. Only leading dot prefixes
    %% are removed; absolute paths, empty components and traversal are not roots.
    Entries = [
        {Path, binary:split(strip_dot_prefix(Path), <<"/">>, [global])}
     || Path <- Paths
    ],
    Target = case Entries of
        [{_, [Root, _ | _]} | _] when Root =/= <<>>, Root =/= <<".">>, Root =/= <<"..">> ->
            case lists:all(fun
                ({_, [First, _ | _]}) -> First =:= Root;
                (_) -> false
            end, Entries) of
                true -> [Root, Filename];
                false -> [Filename]
            end;
        _ -> [Filename]
    end,
    Matches = [
        Path
     || {Path, Parts} <- Entries,
        Parts =:= Target
    ],
    case Matches of
        [Path] -> {ok, Path};
        _ -> error
    end.

strip_dot_prefix(<<"./", Rest/binary>>) ->
    strip_dot_prefix(Rest);
strip_dot_prefix(Path) ->
    Path.

extract(Data, Options) ->
    try erl_tar:extract({binary, Data}, [memory | Options]) of
        {ok, Files} -> {ok, lists:filtermap(fun to_entry/1, Files)};
        {error, _Reason} -> {error, invalid_archive}
    catch
        _:_ -> {error, invalid_archive}
    end.

to_entry({Path, Contents}) when is_list(Path), is_binary(Contents) ->
    {true, {unicode:characters_to_binary(Path), Contents}};
to_entry({Path, Contents}) when is_binary(Path), is_binary(Contents) ->
    {true, {Path, Contents}};
to_entry(_) ->
    false.
