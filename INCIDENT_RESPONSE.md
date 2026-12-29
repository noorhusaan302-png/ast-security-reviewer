# Incident response

First contain, then preserve evidence, then fix. Stopping the service is safe:
it holds no data other than 10 minutes of replay reservations.

```sh
docker compose logs --no-color > incident-$(date +%Y%m%dT%H%M%S).log
curl -s http://127.0.0.1:8080/metrics > incident-metrics.txt
docker compose stop
```

| Incident | Contain | Recover |
| --- | --- | --- |
| Webhook secret exposed | stop the service | rotate the secret at the sender and in the secret store; recreate the container; confirm the old signature returns 401 |
| GitHub token exposed | revoke it on GitHub first | issue a new least-privilege token; audit review comments it posted |
| Source or secret found in logs | restrict access to the logs | purge them, rotate the affected secret, add a regression test before restarting |
| Flood of 401 or 503 | block at the proxy | tighten rate limits; the service rejects unsigned bodies before analysis |
| Crash loop or memory exhaustion | stop intake | keep the triggering input private; reproduce with the CLI; roll back |
| Vulnerable dependency or base image | assess exposure | update the pin, run `mvn verify`, the container test and scans, redeploy |
| Missed or wrong finding | tell the affected reviewers not to rely on the result | reduce to a small case, add it to `SqlFlowAnalyzerTest`, then fix |

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Record what
happened, when it was detected, what was done and which check would have caught
it earlier. The repository does not name an on-call owner: assign one before
any real deployment.
