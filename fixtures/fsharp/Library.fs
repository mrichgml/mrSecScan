namespace VulnerableApp

/// Intentionally defective F# used only as an mrSecScan fixture. Do not copy this code.
module Bugs =
    let emptyFail () =
        failwith ""

    let extraFail () =
        failwith "too many" 5

    let extraRaise () =
        raise (System.InvalidOperationException("x")) 1

    let lostStack () =
        try
            failwith "boom"
        with ex ->
            raise ex

    let first items =
        List.head items

    let blockingWait () =
        async { return 1 } |> Async.RunSynchronously
