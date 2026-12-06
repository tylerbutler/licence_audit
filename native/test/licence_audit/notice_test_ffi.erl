-module(notice_test_ffi).
-export([with_unreadable_file/2, with_unreadable_directory/2,
         assert_native_symlink/1, windows_symlink_type/0,
         invalid_filename_link_type/0,
         returned_nonposix_errors/0, assert_posix_errors_preserved/0]).
-include_lib("kernel/include/file.hrl").

assert_native_symlink(Path) ->
    {ok, #file_info{type = symlink}} = file:read_link_info(Path),
    nil.

windows_symlink_type() ->
    notice_ffi:link_type(<<"unused">>, fun(_) ->
        {ok, #file_info{type = symlink, mode = 8#100644}}
    end).

invalid_filename_link_type() ->
    %% A reference is rejected with badarg before any OS filename lookup.
    notice_ffi:link_type(make_ref()).

returned_nonposix_errors() ->
    [{[<<"badarg">>], returned_error(badarg)},
     {[<<"terminated">>], returned_error(terminated)},
     {[<<"system_limit">>], returned_error(system_limit)},
     {[<<"not_utf8">>], returned_error(not_utf8)},
     {[<<"native_failure">>, <<"雪"/utf8>>, <<"42">>],
      returned_error({native_failure, '雪', 42})}].

assert_posix_errors_preserved() ->
    %% Independently enumerate every POSIX constructor in simplifile 2.7.0.
    lists:foreach(fun(Reason) ->
        {error, Reason} = returned_error(Reason)
    end, [
        eacces, eagain, ebadf, ebadmsg, ebusy, edeadlk, edeadlock, edquot,
        eexist, efault, efbig, eftype, eintr, einval, eio, eisdir, eloop,
        emfile, emlink, emultihop, enametoolong, enfile, enobufs, enodev,
        enolck, enolink, enoent, enomem, enospc, enosr, enostr, enosys,
        enotblk, enotdir, enotsup, enxio, eopnotsupp, eoverflow, eperm,
        epipe, erange, erofs, espipe, esrch, estale, etxtbsy, exdev
    ]),
    nil.

returned_error(Reason) ->
    notice_ffi:link_type(<<"unused">>, fun(_) -> {error, Reason} end).

%% File-content fixtures cannot simulate access denial. Change actual Unix
%% permissions and restore them with try/after even if a Gleam assertion raises;
%% privileged users and Windows cannot exercise the same permission check.
with_unreadable_file(Path, Check) ->
    with_unreadable(Path, 8#200, fun file:read_file/1, Check).

with_unreadable_directory(Path, Check) ->
    with_unreadable(Path, 0, fun file:list_dir/1, Check).

with_unreadable(Path, Mode, Read, Check) ->
    case os:type() of
        {win32, _} -> none;
        {unix, _} ->
            {ok, Original} = file:read_file_info(Path),
            ok = file:write_file_info(Path, #file_info{mode = Mode}),
            try
                case Read(Path) of
                    {error, eacces} -> {some, Check()};
                    {ok, _} -> none
                end
            after
                ok = file:write_file_info(Path, #file_info{mode = Original#file_info.mode})
            end
    end.
