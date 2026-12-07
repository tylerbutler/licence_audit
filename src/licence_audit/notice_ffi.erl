-module(notice_ffi).
-export([has_text/1, link_type/1, link_type/2]).
-include_lib("kernel/include/file.hrl").

link_type(Path) ->
    link_type(Path, fun file:read_link_info/1).

%% Windows symlinks have regular-file mode bits; retain the native type.
link_type(Path, ReadLinkInfo) ->
    case ReadLinkInfo(Path) of
        {ok, #file_info{type = regular}} -> {ok, file};
        {ok, #file_info{type = directory}} -> {ok, directory};
        {ok, #file_info{type = symlink}} -> {ok, symlink};
        {ok, #file_info{}} -> {ok, other};
        {error, Reason} -> {error, file_error(Reason)}
    end.

%% Only simplifile 2.7.0 FileError's POSIX variants are bare atoms.
%% Normalize returned errors, not exceptions raised by ReadLinkInfo.
file_error(Reason) ->
    PosixErrors = [
        eacces, eagain, ebadf, ebadmsg, ebusy, edeadlk, edeadlock, edquot,
        eexist, efault, efbig, eftype, eintr, einval, eio, eisdir, eloop,
        emfile, emlink, emultihop, enametoolong, enfile, enobufs, enodev,
        enolck, enolink, enoent, enomem, enospc, enosr, enostr, enosys,
        enotblk, enotdir, enotsup, enxio, eopnotsupp, eoverflow, eperm,
        epipe, erange, erofs, espipe, esrch, estale, etxtbsy, exdev
    ],
    case lists:member(Reason, PosixErrors) of
        true -> Reason;
        false -> {unknown, unicode:characters_to_binary(io_lib:format("~tp", [Reason]))}
    end.

%% string.trim uses Pattern_White_Space, which excludes NBSP and em spaces.
%% OTP's Unicode whitespace classes reject those blank licence files too.
has_text(Text) ->
    re:run(Text, "\\S", [unicode, ucp, {capture, none}]) =:= match.
