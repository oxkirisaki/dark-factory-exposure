# Exposure — Stage 1: run

One copy-pasteable command, from the repository root (the folder that contains `stage-1/`).
It builds the image and starts the service on port **8080** with no manual steps:

```sh
docker build -t exposure:stage1 -f stage-1/Dockerfile stage-1 && docker run --rm -e PORT=8080 -p 8080:8080 exposure:stage1
```

The service is ready when `GET http://localhost:8080/health` returns `200` (a few
seconds after the container starts; the image builds with network access and runs
without any).

## Notes

- **Port.** To serve on another port, change both `-e PORT=<port>` and `-p <host>:<port>`
  in the run command; the image reads `PORT` (default `8080`).
- **State.** Service state lives in `/var/lib/exposure` inside the container and is kept
  across a restart of the container (`docker restart exposure:stage1`), including a kill:
  every response already sent stays true after the restart. To run several independent
  instances side by side, add a distinct `-v <name>:/var/lib/exposure` volume to each.
- **Harness.** The grading harness builds `stage-1/Dockerfile` itself and starts the image
  with `-e PORT=<port>` and a port mapping; only the HTTP behaviour is exercised, with no
  outbound network at run time. Nothing else needs to be configured.
