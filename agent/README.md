# Agente Windows de Ransomware Shield (Entrega 1: solo modo sombra)

Detecta, puntúa y reporta. **No ejecuta ninguna acción**: toda decisión sale
con `would_have=true` ("habría hecho…"). No hay código que mate procesos ni
toque WFP, ni comando de actualización remota.

## Estructura

- `internal/domain`: puro (stdlib + `contracts`). Score §4.3, histéresis,
  máximo de 24 h, allowlist, decisor §4.4, verificación de sobres y política
  (firma Ed25519 + `policyguard`).
- `internal/app`: pipeline (sensores → enriquecedor → motor → outbox),
  heartbeat, envío en lotes ≤ 500, política, renovación de certificado,
  tamper, vigilancia cruzada, enrolamiento y replay de trazas.
- `internal/adapters`: `store` (bbolt), `transport` (HTTPS + mTLS),
  `logfile`, `tamperlog`, `fake` (tests) y `windows/{dpapi,svc,sensors,...}`.
- `cmd/shield-agent` (CLI + servicio `ShieldAgent`) y `cmd/shield-watchdog`
  (servicio `ShieldWatchdog`).

## Build

```powershell
cd agent
go vet ./...
go test ./...
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o dist\ ./cmd/...
Copy-Item packaging\install-agent.ps1 dist\
```

Test opcional contra el SCM real (crea y borra un servicio descartable):
`$env:SHIELD_SCM_TEST = "1"; go test ./internal/adapters/windows/svc/`.

## Instalación (consola elevada, desde `dist\`)

```powershell
.\install-agent.ps1 -ServerUrl https://app.cliente.com -Token <token>
# piloto con certificado propio:
.\install-agent.ps1 -ServerUrl https://app.cliente.com -Token <token> -ServerCaFile .\ca.pem
.\install-agent.ps1 -ServerUrl https://app.cliente.com -Token <token> -CaPin sha256:<hex del SPKI>
```

Equivale a `shield-agent.exe install --server-url ... --token ...
[--server-ca-file f] [--ca-pin p]`. Deja binarios en
`C:\Program Files\RansomwareShield\`, datos en
`C:\ProgramData\RansomwareShield\` (ACL SYSTEM + Administrators; base
`agent.db`, logs en `logs\`) y los servicios `ShieldAgent` y `ShieldWatchdog`
(LocalSystem, recuperación automática, DACL que niega STOP a quien no sea
SYSTEM; se vigilan mutuamente cada 5 s).

Otros comandos: `shield-agent status [--json]`, `shield-agent run`
(consola), `shield-agent enroll`, `shield-agent uninstall [--keep-data]`,
`shield-agent version`. Para actualizar: `uninstall --keep-data` e
`install` del paquete nuevo (conserva identidad, política y cola).

## Trazas de calibración

`testdata/traces/*.jsonl` (sintéticas): `TestReplayGate` exige que ninguna
benigna llegue a Critical y que todas las maliciosas sí, con la política por
defecto. El formato está documentado en `internal/app/replay.go`.
