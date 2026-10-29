# Port knocking lab

A hands-on lab for the video on port knocking: knock a door open, watch someone sniff and replay the knock, then see Single Packet Authorization (SPA) stop the replay.

Video: (link coming soon)

There are two ways to play, and both are safe.

## Web lab (no install)

Open the hosted lab: https://benjamin-small.github.io/port-knocking-lab/

It is a small simulation in your browser. Nothing leaves the page. It needs a wide screen: a laptop or desktop window at least 1100 px wide.

To run it locally, clone this repo and open `index.html` in your browser. That works straight from the file. For SPA mode in Safari, serve the folder instead:

```sh
python3 -m http.server
```

then visit http://localhost:8000/.

## Docker lab (real tools)

A four-container network on your own machine with a real SSH server, `knockd`, `fwknop`, `tcpdump` and a replay script. Nothing is published to your computer's ports. Start with [docker/README.md](docker/README.md).

## Safety

This is a lab. Everything uses made-up addresses in `203.0.113.0/24`, inside the simulation or inside Docker. Never knock on, scan or replay packets at hosts you don't own or have permission to test.

## Licences

- Code and docs: MIT, see [LICENSE](LICENSE).
- Departure Mono font (`fonts/DepartureMono-Regular.woff2`): SIL Open Font License 1.1, see [fonts/OFL.txt](fonts/OFL.txt).
- `img/over9000.jpg`: the author's own photo.
- No other third-party assets are bundled. The Docker lab downloads Debian packages (knockd, fwknop and others) when you build it; they keep their own licences.
