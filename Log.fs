namespace Rbt.WebRtc

[<RequireQualifiedAccess>]
type LogLevel =
    | Debug
    | Information
    | Warning
    | Error

/// Minimal logging hook so the library has no logging-framework dependency.
/// Assign `WebRtcLog.sink` once at startup (e.g. forward to Serilog or
/// Microsoft.Extensions.Logging). The default sink discards everything.
module WebRtcLog =
    let mutable sink : LogLevel -> string -> unit = fun _ _ -> ()
    let log level (msg: string) = sink level msg
    let debug (msg: string) = sink LogLevel.Debug msg
    let info (msg: string) = sink LogLevel.Information msg
    let warn (msg: string) = sink LogLevel.Warning msg
    let error (msg: string) = sink LogLevel.Error msg
    /// printf-style debug logging.
    let debugf fmt = Printf.kprintf debug fmt
