# Exposure - Stage 4: run

From the repository root (the folder that contains `stage-4/`), build and start
the service on port **8080** with one command:

```sh
docker build -t exposure:stage4 -f stage-4/Dockerfile stage-4 && docker run --rm -e PORT=8080 -p 8080:8080 exposure:stage4
```

The service is ready when `GET http://localhost:8080/health` returns `200`. The
offline operations dashboard is at `http://localhost:8080/dashboard` and needs no
assets from another host.

## Notes

- **Port.** To use another port, change both `-e PORT=<port>` and
  `-p <host>:<port>` in the run command. The image reads `PORT` (default `8080`).
- **State.** Service state lives in `/var/lib/exposure` inside the container.
  It survives `docker restart`, including a restart that kills the process
  without a shutdown step. Add a named volume to retain it after the container
  is removed: `-v exposure-state:/var/lib/exposure`.
- **Stage-3 transfer.** `POST /_test/import` accepts this service's export and a
  Stage-3 export. Imported Stage-3 advisories were never amended or withdrawn,
  there are no acceptances, and the quarter continues from where the export left
  it. A response completed before the export is repeated exactly as it was.
  After such an import, a scan dated before the highest `day` the document
  records is `409 stale_time`, and `known` must also be at least that day;
  earlier is `422 validation_failed`.
- **Historical reads.** `GET /exposures`, `GET /summary` and
  `GET /deployments/{deployment_id}` accept `?as_of=<day>` (a day from `0` to
  the highest accepted `day`, checked after `limit` and `after`) to show the
  fleet as it stood at the end of that day. `?known=<day>` together with
  `?as_of=<day>` shows day `as_of` as the service knew it at the end of day
  `known`; `known` without `as_of` is `422 validation_failed`.
- **Amendments and withdrawals.** `POST /advisories/{id}/amendments` and
  `POST /advisories/{id}/withdrawal` (feed) take `Idempotency-Key` (§12).
  Amending, withdrawing or flagging a withdrawn advisory is `409 withdrawn`.
  The advisory record always carries `amended_day` and `withdrawn_day` (or
  `null`).
- **Late scans.** A scan's `day` may lag up to 14 days behind the highest
  accepted `day`; anything older is `409 stale_time`. Every other request keeps
  the exact-watermark rule.
- **Accepted risk.** `POST /acceptances` (team own deployments, or ops) records
  `from`/`until` until-acceptances. An accepted exposure is not overdue and
  weighs nothing; every exposure record carries `accepted_until`.
- **Harness.** The grading harness builds `stage-4/Dockerfile`, starts it with
  `-e PORT=<port>` and a port mapping, and exercises only HTTP. The runtime
  image needs no outbound network.
- **Local verification.** From `stage-4/`, run
  `python -m pytest -p no:asyncio -q`. The max-scale smoke is
  `python bench/smoke_max_scale.py --world "<kickoff-repo>/challenges/exposure/test"`;
  see `bench/RESULTS.md` for the recorded results.
