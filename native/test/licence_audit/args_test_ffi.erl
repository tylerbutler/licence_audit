-module(args_test_ffi).
-export([arguments/2, charlist_arguments/2]).

%% BitArray inputs deliberately allow malformed bytes without lying about
%% Gleam's String representation. Results cross the real production boundary.
arguments(Plain, IsEscript) ->
    args_ffi:arguments(Plain, IsEscript).

charlist_arguments(Plain, IsEscript) ->
    args_ffi:arguments(
        [unicode:characters_to_list(Argument) || Argument <- Plain],
        IsEscript
    ).
