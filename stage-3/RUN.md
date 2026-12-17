# Exposure - Stage 2: run

From the repository root (the folder that contains `stage-2/`), build and start
the service on port **8080** with one command:

```sh
docker build -t exposure:stage2 -f stage-2/Dockerfile stage-2 && docker run --rm -e PORT=8080 -p 8080:8080 exposure:stage2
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
- **Stage-1 transfer.** `POST /_test/import` accepts this service's export and a
  Stage-1 export. Imported Stage-1 packages become `plain`, while the watermark,
  idempotency records, and completed responses are preserved exactly.
- **Harness.** The grading harness builds `stage-2/Dockerfile`, starts it with
  `-e PORT=<port>` and a port mapping, and exercises only HTTP. The runtime
  image needs no outbound network.
- **Local verification.** From `stage-2/`, run
  `python -m pytest -p no:asyncio -q`. The official Stage-2 optimizer comparison
  is `python bench/compare.py --world <exposure-test-dir> --seeds 1-8`; see
  `bench/RESULTS.md` for the recorded results.
