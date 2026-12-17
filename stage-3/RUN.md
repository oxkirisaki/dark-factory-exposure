# Exposure - Stage 3: run

From the repository root (the folder that contains `stage-3/`), build and start
the service on port **8080** with one command:

```sh
docker build -t exposure:stage3 -f stage-3/Dockerfile stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 exposure:stage3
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
- **Stage-2 transfer.** `POST /_test/import` accepts this service's export and a
  Stage-2 export. Imported Stage-2 releases require nothing, every package keeps
  its ecosystem, and the quarter continues from where the export left it.
  Responses completed before the export are repeated exactly as they were.
  After such an import, `as_of` must also be at least the highest `day` the
  document records; earlier is `422 validation_failed`.
- **Historical reads.** `GET /exposures`, `GET /summary` and
  `GET /deployments/{deployment_id}` accept `?as_of=<day>` (a day from `0` to
  the highest accepted `day`, checked after `limit` and `after`) to show the
  fleet as it stood at the end of that day.
- **Harness.** The grading harness builds `stage-3/Dockerfile`, starts it with
  `-e PORT=<port>` and a port mapping, and exercises only HTTP. The runtime
  image needs no outbound network.
- **Local verification.** From `stage-3/`, run
  `python -m pytest -p no:asyncio -q`. The official Stage-3 optimizer comparison
  is `python bench/compare_world3.py --world "<kickoff-repo>/challenges/exposure/test" --seeds 1-8`;
  see `bench/RESULTS.md` for the recorded results.
