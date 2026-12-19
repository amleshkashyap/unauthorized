## Dashboard

### Authenticated Traffic Flowing In The Application
<img width="800" height="500" alt="Screenshot 2026-12-20 025437" src="https://github.com/user-attachments/assets/fac33ae3-9b61-477c-b2a2-aba2f64564f2" />

### Blocking A Source IP
<img width="750" height="450" alt="Screenshot 2026-12-20 025601" src="https://github.com/user-attachments/assets/a91ed004-c84f-42a6-82cf-96dcd68ee824" />

### Current Error
<img width="1100" height="140" alt="Screenshot 2026-12-20 035217" src="https://github.com/user-attachments/assets/cc653454-f3fb-4ab2-a257-e5d986dcd564" />

### Notes
* You need to update the deployment setting to linux-nftables and enable deployment.
* For any discussion on how to use or go through code walkthrough, contact me on [LinkedIn](https://www.linkedin.com/in/amleshkashyap) - don't ask me anything about the Desktop app version
* Majority of the application has been generated with the help of LLM. The generated documentation should ideally be sufficient to setup the application. Basic Concepts -
  - `sentinel-spring-boot-starter` module is a library that has to be used in another application - look at this application for example - [sample app](https://github.com/amleshkashyap/evals/blob/main/whoami/src/main/java/com/askable/whoami/config/SecurityConfiguration.java#L58)
  - this library captures all authenticated requests only, extracts some data and makes an API call to another application `sentinel-agent` (which has to be run separately, typically running on port 9417).
  - `sentinel-agent` receives the events from your spring application (eg, above `whoami` application) and stores the data in-memory (for now).
  - `sentinel-desktop` is a desktop tool that has to be run as a separate process to read from `sentinel-agent` - it can be used for other tasks too as given in the images earlier
  - currently, the decision engine to automatically block some IP address does nothing - you can implement your own logic. Future work involves building Deep Learning models as well as integrating another agentic system to detect malicious traffic.
  - when being asked for password - use `local-dev-change-me`



# Sentinel

Sentinel is a small, deployment-aware security telemetry suite. The repository contains a remote agent, a Spring Security starter for in-process capture, a shared event model, and a JavaFX console. ML and blocking policy are extension points; the default decision is observe-only.

## Modules

| Module | Purpose |
| --- | --- |
| `sentinel-core` | Canonical event, decision, processing and enforcement APIs |
| `sentinel-agent` | Standalone Spring Boot telemetry receiver, bounded event buffer, REST API and browser console |
| `sentinel-spring-boot-starter` | Captures authenticated Spring Security requests inside an application and invokes a local decision/enforcement pipeline |
| `sentinel-desktop` | JavaFX desktop console polling the agent API |

The build uses Java 17, Spring Boot 3.5.16, and JavaFX 21.0.12. JavaFX 21 runs on JDK 17 or newer. [Spring Boot 3.5 system requirements](https://docs.spring.io/spring-boot/3.5/system-requirements.html) · [OpenJFX 21 release notes](https://openjfx.io/highlights/21/)

## Start the standalone agent

Configure a non-default API key before exposing the API:

```powershell
$env:SENTINEL_API_KEY = "replace-with-a-long-random-secret"
mvn -pl sentinel-agent -am package -DskipTests
docker build -t sentinel-agent:0.1.0 -f sentinel-agent/Dockerfile sentinel-agent
java -jar sentinel-agent/target/sentinel-agent-0.1.0-SNAPSHOT.jar
```

The Dockerfile expects the Maven artifact under `sentinel-agent/target`. Run the image with a secret `SENTINEL_API_KEY`; it uses a non-root user and binds the API to the container interface.

The agent binds to `127.0.0.1:9417` by default. Open `http://127.0.0.1:9417/` for the web console and enter the key. The browser stores it in local storage and sends it in `X-Sentinel-Key`. Set `SENTINEL_BIND=0.0.0.0` only behind TLS and an appropriate network policy or reverse proxy; startup rejects a network bind unless the key has at least 32 characters. Actuator endpoints use a separate loopback-only management listener on port 9418 by default.

All `/api` routes require the shared key. The intake request accepts one event per POST:

```json
{
  "observedAt": "2026-12-15T10:30:00Z",
  "sourceIp": "198.51.100.27",
  "sourcePort": 50412,
  "destinationIp": "10.0.1.8",
  "destinationPort": 443,
  "method": "POST",
  "packetFlag": "ACK",
  "authorization": "Bearer example-token",
  "path": "/api/orders",
  "deployment": "kubernetes-ingress"
}
```

```sh
curl http://127.0.0.1:9417/api/events \
  -H 'X-Sentinel-Key: replace-with-a-long-random-secret' \
  -H 'Content-Type: application/json' \
  -d '{"sourceIp":"198.51.100.27","sourcePort":50412,"destinationIp":"10.0.1.8","destinationPort":443,"method":"POST","packetFlag":"ACK","authorization":"Bearer example-token","path":"/api/orders","deployment":"nginx-lua"}'
```

Available read endpoints are `GET /api/events?limit=200`, `GET /api/stats`, and `GET /api/config`. Prometheus scrapes `/actuator/prometheus` on the separate management listener (port 9418 by default); Sentinel exports accepted, evicted, and retained event metrics. The event buffer is in-memory and bounded (default 20,000, configurable with `SENTINEL_RETENTION`); it is intentionally replaceable through `EventStore` before using the agent as a durable audit system.

## JavaFX desktop console

With the agent running:

```powershell
mvn -DskipTests install
mvn -f sentinel-desktop/pom.xml javafx:run
```

The desktop defaults to `http://127.0.0.1:9417`; enter the agent URL and API key in the connection fields. The key is masked while you type.

## Add the in-process Spring Security variant

Install the local starter into your Maven repository or publish it, then add `sentinel-spring-boot-starter` to the application. The auto-configuration supplies a capture filter and a default observe-only decision pipeline. Add the filter after Spring Security authorization in the application’s existing chain:

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http,
                                        SentinelEventCaptureFilter sentinelFilter) throws Exception {
    http
        .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
        .with(SentinelSecurityConfigurer.sentinel().captureWith(sentinelFilter),
              Customizer.withDefaults());
    return http.build();
}
```

By default, only successfully authenticated application requests are reported. The filter records the remote/local socket addresses, request method/path and packet flag `UNKNOWN` (servlet APIs do not expose TCP flags). To use the shared endpoint variant instead of local processing, implement a `SentinelEventHandler` that POSTs each event to `/api/events` with the configured agent key.

Provide your own `DecisionEngine` bean for ML/policy and an `EnforcementAdapter` bean for your environment. The default is `OBSERVE`, and `GuardedEnforcementAdapter` is a second opt-in latch for actions. The starter’s settings are under `sentinel.capture` (`enabled`, `deployment`, `mode`, `enforcement-enabled`, `webhook-url`, `webhook-token`, and `nft-family/table/set`). Do not enable enforcement until the policy and integration have been reviewed.

## Deployment configuration

The agent and starter accept the same deployment modes:

| Mode | Configuration / integration |
| --- | --- |
| `observe-only` | Default; collect and display events, no enforcement |
| `linux-nftables` | Add a source IP to a pre-created nftables set through a parameterized `nft` process invocation |
| `nginx-lua` | Send block decisions to a configured authenticated webhook that updates the OpenResty shared dictionary/Lua policy |
| `kubernetes-ingress` | Send block decisions to the controller integration webhook; use a controller-specific adapter for annotation, policy, or CRD semantics |
| `docker-proxy` | Send decisions to a configured webhook; suitable for an app/Nginx sidecar control endpoint |

Set `SENTINEL_DEPLOYMENT_MODE` to one of these values. For network-backed adapters, set `SENTINEL_ENFORCEMENT_WEBHOOK` and optionally `SENTINEL_ENFORCEMENT_TOKEN`. For nftables, set `SENTINEL_NFT_FAMILY`, `SENTINEL_NFT_TABLE`, and `SENTINEL_NFT_SET`. The agent’s `SENTINEL_ENFORCEMENT_ENABLED` defaults to `false`; the starter property `sentinel.capture.enforcement-enabled` also defaults to `false`. Even an ML decision of `BLOCK` is ignored until explicitly enabled.

The webhook contract is a POST with JSON `{ "action":"block", "address":"…", "eventId":"…", "reason":"…" }`. The webhook should authenticate its caller, validate the address, and apply a short-lived deny entry with a TTL. Do not expose an unauthenticated management endpoint to the public network. NGINX Lua shared dictionaries, Kubernetes ingress policy APIs, and Docker network controls vary by controller/runtime, so the webhook is an adapter boundary rather than a claim that one configuration works across every vendor.

Deployment sketches:

- **Nginx + Lua:** app sends telemetry to the agent after auth; agent runs on the host or in a management container. `examples/nginx-lua/sentinel.lua` checks the shared deny dictionary, and `sentinel_control.lua` handles the webhook contract. The paired private listener sample is `examples/nginx-lua/sentinel-control.conf`; expose it only on a private listener with an allowlist, not the public Nginx listener.
- **Linux firewall:** run the agent with only the privileges required for `nft`, preferably via a narrow sudoers rule or a separate privileged helper. Create the named nftables set and its input-chain lookup rule ahead of time. The application itself does not need firewall privileges.
- **Kubernetes:** run the agent as a separate Deployment/DaemonSet with a ClusterIP Service; application pods report events over authenticated TLS. Bind a controller-specific webhook or policy adapter to a restricted service account and namespace. Avoid granting cluster-admin.
- **Docker, same host:** use a sidecar/host-network service or Unix-domain socket relay. Container network namespaces are distinct; changing the app container’s firewall does not automatically affect the host or sibling Nginx container.
- **Docker, split containers:** send events from the app container to the agent service by Compose service name. Place the enforcement webhook alongside the Nginx container or at the Docker host boundary.

For Kubernetes, create a Secret named `sentinel-agent` with an `api-key` entry, then apply `examples/kubernetes/sentinel-agent.yaml`. Its management probe port is bound to the pod interface for probes; restrict access to port 9418 with a NetworkPolicy.

## Event and credential handling

The `authorization` field is accepted for schema compatibility, but the shared event model masks it immediately (scheme plus bullets). Raw bearer tokens and passwords are never retained or shown by either console. If future modeling needs credential features, derive non-reversible features inside the application and send those instead. Source/destination metadata supplied by clients is only as trustworthy as the caller and its network path; configure trusted-proxy handling before relying on client IPs.

## Current implementation boundary

The agent has a local rolling buffer, simple key auth, REST ingestion/query, health endpoints, and a live-polling web console. The desktop console polls the same API. Persistence, rate limiting, mTLS, per-application identities, multi-agent aggregation, high-volume queueing, and ML are intentionally extension points for the next iteration. TCP packet flags are provided by callers where available; Spring servlet capture emits `UNKNOWN` because HTTP request APIs cannot infer SYN/ACK/FIN.
