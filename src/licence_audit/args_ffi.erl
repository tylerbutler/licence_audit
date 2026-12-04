-module(args_ffi).
-export([arguments/0, arguments/2]).

%% Gleam has no core argv API. Escript adds its own filename to OTP's plain
%% arguments; keep that out of CLI options without dropping native-launcher args.
arguments() ->
    arguments(init:get_plain_arguments(), init:get_argument(escript) =/= error).

%% Injectable raw-argument boundary. Validate the entire input before filtering;
%% neither a conversion tuple nor a successfully decoded prefix may reach Gleam.
arguments(Plain, IsEscript) ->
    case decode_arguments(Plain, []) of
        {ok, [_Program | Rest]} when IsEscript -> {ok, Rest};
        Result -> Result
    end.

decode_arguments([], Accumulator) ->
    {ok, lists:reverse(Accumulator)};
decode_arguments([Argument | Rest], Accumulator) ->
    case unicode:characters_to_binary(Argument, utf8) of
        Binary when is_binary(Binary) ->
            decode_arguments(Rest, [Binary | Accumulator]);
        {error, _Prefix, _Rest} ->
            {error, {usage, <<"Command-line argument contains invalid UTF-8">>}};
        {incomplete, _Prefix, _Rest} ->
            {error, {usage, <<"Command-line argument contains incomplete UTF-8">>}}
    end.
