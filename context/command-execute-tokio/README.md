# reqsign-command-execute-tokio

Tokio-based command execution for reqsign.

This crate provides `TokioCommandExecute`, an implementation of
`reqsign_core::CommandExecute` backed by `tokio::process`. It is intended for
credential providers that invoke external programs, such as AWS credential
processes and cloud provider CLIs.

## Usage

```rust
use reqsign_command_execute_tokio::TokioCommandExecute;
use reqsign_core::Context;

let context = Context::new().with_command_execute(TokioCommandExecute);
```

Command execution is supported on native targets. On WebAssembly targets the
implementation returns an unsupported-operation error.

## Command Timeout

Credential helpers can stall while waiting for input or an external service.
An application can set a deadline for command exit and output collection:

```rust
use reqsign_command_execute_tokio::TokioCommandExecute;
use reqsign_core::Context;
use std::time::Duration;

let executor = TokioCommandExecute.with_timeout(Duration::from_secs(10));
let context = Context::new().with_command_execute(executor);
```

The timeout starts after the command is spawned. On expiry, the executor
terminates and reaps the direct child before returning an error. Descendant
processes are outside the scope of this option. The configured adapter also
asks Tokio to terminate the direct child if the calling future is dropped.
Enable the Tokio runtime's time driver to use this option. The default
`TokioCommandExecute` still waits without a timeout.

## License

Licensed under [Apache License, Version 2.0](./LICENSE).
