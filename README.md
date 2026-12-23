# vcap-verifier

The public verifier: a static page that validates a sealed file entirely in the
browser, and the **isomorphic verification core** shared with the platform's API
and the server-side libraries.

Free, client-side, no account. This is the guarantee that makes everything else
sellable: anyone — a judge, a journalist, a customer who fell out with us — can
check a file without trusting us.

## Status

Started early (phase 1, September 2026) because the core is what the platform
API and the libraries import: `core/` verifies the signature layer of vcap/1.0
and passes every conformance vector of `vcap-spec`, evaluates RFC 3161 tokens
against injected TSA roots and Android attestation chains against the pinned
Google roots (the §7 proven level and ceiling); `web/` is a first static page
over it, carrying its trust sets — `trust/logs.json`, `trust/tsa.json` and
`trust/chains.json` are bundled into the build and published unchanged beside
the page. The page and the CLI read an `anchor` from the public chain it names,
through the JSON-RPC endpoint `trust/chains.json` lists, so anchoring is
checkable without us; the core itself still contacts nothing (the caller
injects the transport). Both revocation questions §7 asks are implemented as
*injected* lookups too: the chain's status list and the log's signed answer
about the device key. Given neither, a verdict says *chain revocation not
checked* and *revocation not checked* and stops at amber — green is the one
verdict that cannot be reached from the file alone, by design. The §7.1
position level is computed on its own axis — `declared` from the signed
coordinates, `corroborated` from a `location_corroboration` under an injected
log key — and never moves the ceiling.

Not yet: App Attest (the iOS proven level comes from the registry leaf, which is
where enrolment puts it), a page that actually reaches a log or a status list.

## Design constraints

- **One verification core, four consumers** (this page and the CLI, the
  platform API, the JavaScript library, the app's offline verdict). Same input, same verdict,
  same wording. The conformance suite from `vcap-spec` is a required CI gate in
  all of them.
- **No server of ours in the verification path.** Registry proofs, anchor paths
  and timestamp chains are checked from data carried in the file; the answers
  that need a network are injected by the caller, and without them the verdict
  degrades and says so. The one the page and the CLI do fetch is the root an
  anchor's contract stored, read from a **public chain RPC** listed in
  `trust/chains.json` — a third party's endpoint, never ours. That endpoint is
  a **trust point**: the verifier is not a light client, it checks the
  endpoint's chain id and then believes the root it returns, so a lying RPC
  could fake a root. It is sent the anchor id, never the file or the proof.
  **On the page that read is off until the reader asks**: an anchored verdict
  says *anchoring not verified* and offers the read, naming the endpoint and
  the anchor id it would send (and, like any request, the reader's address);
  one click, or the switch under *Advanced*, turns it on for the visit. The CLI
  reads it by default and `--offline` sends nothing. Offline, or with the read
  not taken, the anchor is *not consulted* — *anchoring not verified*, never a
  failure.
- **The detector is a separate download, and the page is whole without it.**
  Distillation under 10 MB was dropped: what exists is the full
  model at 34.2 MB, so it is never fetched on load and never precached. It is
  fetched when a file needs it and digest-checked before it runs: at once for a
  proof that declares a watermark, with the signature's verdict on the page
  first and the watermark line filled in when the detector answers; for a file
  with no proof, only after the reader agrees to the stated download (about
  62 MB with the engine). Its absence is *watermark not evaluated* with the
  reason — a weaker verdict, not an error. The verifier states which model
  looked.
- **One drop on first visit, everything else one click away.** The page opens
  on a question, one dropzone and one status line; dropping a file works with
  the shipped defaults. The detector, a separate `.vcap` proof and the three
  trust sets sit in one closed *Advanced* disclosure whose summary line names
  what is in use (`Using: 1 log · 1 timestamp authority · 1 chain · pinned
  detector`) and says *custom* as soon as anything was changed.
- **Reproducible build**, every shipped file hashed and published, so an expert
  can prove which verifier produced a given verdict — by rebuilding it. The
  manifest carries a detached signature that proves **continuity of the signing
  key, not identity** (`signing/README.md`); rebuilding, not the signature, is
  what the trust rests on.

## Layout

```
core/    isomorphic verification core (TypeScript, WebCrypto only — no Buffer, no Node API)
         built to dist/ with declarations for consumers that compile; see core/README.md
cli/     `vcap-verify`, a verdict from a shell (see cli/README.md)
trust/   what the page and the CLI trust by default, as data: the transparency
         logs (`logs.json`), the timestamping authorities (`tsa.json`) and the
         chains and RPC endpoints anchors are read from (`chains.json`), all
         published unchanged beside the page — see trust/README.md
web/     the static verifier page (esbuild, one bundle with its SHA-256 published)
spec/    vcap-spec as a git submodule: the conformance vectors the core runs in CI
bin/     sign and verify a build manifest (the key itself lives outside every repo)
signing/ the published key, the log of signed manifests, and what the signature is worth
```

## Working on it

The vectors run from the `spec` submodule (public, MIT) when it is checked out
and from the committed snapshot `core/vectors` otherwise; `npm run vectors:sync
--workspace core` refreshes the snapshot, `vectors:check` fails when the two
differ, and CI runs both.

```
git submodule update --init      # the spec and its vectors
npm ci
npm run typecheck && npm test    # core: the spec vectors, attachments, evidence; web: the layout ports
npm run build --workspace web    # web/dist: index.html, verifier.js (+ .sha256), detector.js, detector-runtime.js, the engine's wasm, detector.json, logs.json, tsa.json, chains.json, sw.js, hashes.json, HASHES.md, metafile.json, manifest, icon, the Geist fonts and their licence
npm run test:e2e --workspace web # Playwright against web/dist: offline use, the verdict and the watermark paths (needs `npx playwright install chromium` once)
npm run dev --workspace web      # serves the page with a watcher (no service worker: dev builds are not cached)
```

## Public page

The page is served at **https://verify.vcap.gregoriogalante.com/**, from a host
of ours: stock nginx over a directory on the platform's host, filled by hand
with a `web/dist` built here. It was on GitHub
Pages until September 2026; three things moved it, none of them about trust —
and all three are still why Pages is the *mirror* below and not the primary:

- the **model is same-origin**, so its 34.2 MB download needs no CORS and no
  second host;
- the page is **cross-origin isolated** (COOP/COEP), which is what gives
  onnxruntime-web `SharedArrayBuffer` and therefore more than one WASM thread —
  measured at 2.3–2.6× on this machine (*What it costs* below);
- **media types are ours to get right**: a `.mjs` served as `octet-stream` makes
  the browser refuse the module with an error no user can read, and a `.wasm`
  without `application/wasm` cannot be compiled while it streams.

What did not change is the part that matters: the page is static, nothing is
fetched from our infrastructure to reach a verdict, and once the service worker
has installed the only requests a verdict can make are the anchor read from the
public chain RPC in `chains.json` — only when the reader asks for it — and,
when a file needs it, the detector. **Our host serves the page; it is not
in the verification path** — which is why the hashes below, and not the
hostname, are what the page asks to be trusted on. Anyone who would rather not
fetch it from us can serve the same `dist/` anywhere, sub-path included: every
URL the build produces is relative.

### What the page may load: its Content-Security-Policy

"Nothing leaves the browser" is enforced by the browser, not only promised in
the source. `index.html` carries a CSP `<meta>` that `build.mjs` fills in from
the files it describes:

```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval';
style-src 'self' 'sha256-<the one inline style>'; img-src 'self' blob: data:;
font-src 'self'; connect-src 'self' <the RPC origins of trust/chains.json>;
worker-src 'self' blob:; manifest-src 'self'; object-src 'none';
base-uri 'none'; form-action 'none'
```

`wasm-unsafe-eval` is what onnxruntime needs to compile the detector's engine
and `blob:` workers are its threads; the one origin outside the page is the
chain endpoint, and only for a read the reader asked for. A Playwright test
drives a verdict, the detector path and the mark offer and fails on any
violation the browser reports.

The registry the page links a photo's mark to is a build-time constant:
`VCAP_TRACE_URL`, defaulting to the reference deployment's registry
(`https://console.vcap.gregoriogalante.com/t`). A build for another deployment
sets it and gets its own link; the published build uses the default, which is
why its hashes reproduce from a plain clone.

CI is unchanged and is still the gate: typecheck, the core against the spec
vectors, the double clean build with one set of hashes (`build-web.yml`), and
the offline suite against that same artifact, run twice — once shaped like the
primary and once like the mirror below. Neither host is published by a push to
`main`: the upload to our host and `pages-mirror.yml` are both run by hand,
a deliberate gesture on a public page.

### Mirror on GitHub Pages

The same bytes are also published at
**https://vcap-org.github.io/vcap-verifier/**, a **mirror**. The primary is the
address above; this one exists because the primary is a single CX23 in
Helsinki, and a page whose whole argument is *you do not need us to verify*
should not go down with us.

A second host does not ask for more trust — it asks for less. The two can be
diffed against each other, and both against a build the reader made themselves:

```sh
diff <(curl -s https://verify.vcap.gregoriogalante.com/hashes.json) \
     <(curl -s https://vcap-org.github.io/vcap-verifier/hashes.json)
```

One manifest means one set of file hashes on both hosts. It holds by
construction, and the construction is checkable: `.github/workflows/pages-mirror.yml`
publishes the `web-dist` artifact of `build-web.yml` — the tree two clean
checkouts reproduced, the same artifact that goes to the primary — and never
builds its own. The build is path-agnostic, so the sub-path costs nothing: no
URL it emits is absolute, and CI runs the whole end-to-end suite under
`/vcap-verifier/` with no COOP/COEP to keep that proved rather than asserted.

`hashes.json.sig` is served there too, and it is the **same** signature, not a
second one. The private key never reaches a runner: `bin/mirror-signature.mjs`
restores the 64 bytes from [`signing/manifests.jsonl`](signing/manifests.jsonl),
where the key holder recorded them when they published by hand, and **refuses**
when this manifest has no entry — so the mirror can never run ahead of the
primary, and never serves an unsigned copy of a signed page.

Two things the mirror does not have, said rather than discovered — it serves
`MIRROR.md` next to the page saying the same:

- **no detector**: the 34.2 MB model lives next to the primary, outside git and
  outside the manifest. The engine is mirrored, the model is not, so a
  file that needs the detector there finds no model. The page stays whole — *watermark
  not evaluated*, every other verdict unchanged.
- **no cross-origin isolation**: GitHub Pages does not send COOP/COEP, so no
  `SharedArrayBuffer` and one WASM thread instead of several — the 2.3–2.6×
  measured below, in reverse. Slower, not wrong.

The page itself is byte-identical on both hosts and therefore says nothing
about which one it is on. That is deliberate: telling the reader would mean
either a build flag (two builds, two sets of hashes — the one thing this must
not cost) or a hostname compiled into the bundle, and a hostname in a public
repository is there for good. The host-specific claims live in host-specific
files instead: this section, and the `MIRROR.md` served beside the mirror.

### Offline use

The page is a static app that installs itself: `sw.js`, generated by the
build, precaches every shipped file under a cache named after a build id
derived from their hashes, so a new deploy replaces the old cache and an old
one never serves a new page's request. Once the footer says *available
offline*, the page verifies files with no network at all — which is the
product invariant made literal: an anchor then reads *anchoring not verified*
(the chain could not be read), a declared watermark *watermark not evaluated*,
and nothing else changes. It fetches nothing else: no analytics, no roots, no
logs: the trusted logs, the TSA roots and the chain list are shipped **in** the
build and hashed like the rest.

This is tested, not asserted: `web/test/offline.spec.ts` (Playwright, the
`offline` job in CI, run against the same `web-dist` artifact the
reproducibility job hashed) loads the page from a local static server that
sends the live host's headers, waits for the worker, **stops the server and takes the
browser offline**, reloads, and verifies four vectors — authentic, tampered,
no proof, and a sidecar-only proof handed over through the page's second
input — from the cache alone, plus an anchored proof that must read *not
consulted* rather than *not found*, checking that nothing beyond the page's
origin answered and that the only other origins even tried are the RPC
endpoints `trust/chains.json` lists. `web/test/chain.spec.ts` covers the online
half against a stubbed RPC: the anchor reads *anchored on base-sepolia, block
N*, and only the listed RPC origins are contacted. It serves at the root with the live host's headers;
`VCAP_TEST_BASE=/somewhere/ VCAP_TEST_ISOLATION=off npm run test:e2e --workspace web`
runs the same suite under a sub-path with no COOP/COEP — the mirror's shape, and
anybody else's — which is the cheapest proof that the build stayed path-agnostic
and that a host whose headers are not ours costs threads and nothing else. CI
runs both shapes.

### Published hashes

Every publish puts, next to the page:

- `https://verify.vcap.gregoriogalante.com/hashes.json` — the SHA-256 of every
  shipped file, the commit it was built from, and the tool versions
  (`toolchain.esbuild`, `toolchain.node`);
- `https://verify.vcap.gregoriogalante.com/HASHES.md` — the same, for a reader;
- `https://verify.vcap.gregoriogalante.com/verifier.js.sha256` — the bundle
  hash alone, `sha256sum -c` format.

Serving the page ourselves makes these **more** load-bearing, not less: on a
third party's host the bytes were at least not ours to change quietly. The
answer is the same one it always was, and it is why the build is reproducible —
rebuild the commit in the footer and compare. A reader who wants no part of our
host can take `hashes.json`, rebuild, and serve the result themselves.

The page footer shows its own bundle hash and commit, so a user can compare
the page in front of them with `hashes.json` and with the CI run for that commit
(the `reproducible` job of `build-web.yml` prints `HASHES.md` in its log).

- `https://verify.vcap.gregoriogalante.com/hashes.json.sig` — a detached
  Ed25519 signature over that manifest.

**What the signature proves is continuity, not identity.** It says the manifest
was signed by the key in [`signing/public-key.pem`](signing/public-key.pem),
the same key that signed every earlier manifest in
[`signing/manifests.jsonl`](signing/manifests.jsonl). It does **not** say who
holds that key: there is no legal entity behind it, no certificate
and no key-management service, so it is not eIDAS, not an advanced
electronic signature, and not a claim about a person or a company. The key
lives on one machine, outside every repository, and whoever has that disk can
sign — which is exactly why the claim
is kept this small. [`signing/README.md`](signing/README.md) spells out both
halves, the by-hand checks with `openssl`, and what a rotation looks like.

The signature is **detached and outside the manifest it certifies** — not
outside `dist/`. `bin/sign-build.mjs` writes it to `web/dist/hashes.json.sig`,
so publishing a build copies one directory and not two; what keeps the build
reproducible is that `hashes.json` does not list it and the two clean builds CI
diffs never carry one. A signature inside the *manifest* would change the tree
it certifies.

What still makes the hashes worth something is not the signature — it is that
anyone can reproduce them:

### Reproducing the published build

The build is deterministic: no timestamps, no absolute paths (the bundle
metafile is checked for them), no environment in the output beyond what
`hashes.json` records. Same commit, same toolchain, same bytes.

```
git clone --recurse-submodules https://github.com/VCAP-org/vcap-verifier
cd vcap-verifier
git checkout <commit>          # the one in hashes.json / the page footer
nvm use                        # exact Node version from .nvmrc
npm ci                         # exact dependency tree from package-lock.json
npm run build --workspace web
sha256sum web/dist/*           # compare with the published hashes.json
node bin/verify-build.mjs web/dist   # or have the script do it, signature included
```

The script is a convenience, not the procedure: every check it runs is written
out as a shell command in [`signing/README.md`](signing/README.md), because
somebody auditing this page should not have to run code of ours to check it.

`verifier.js` and `index.html` depend only on the sources and on the pinned
esbuild version (`web/package.json`, exact), so they reproduce on any OS and
any Node 22. `hashes.json` and `HASHES.md` also record `process.version`, so
they reproduce byte for byte only with the Node in `.nvmrc`; a mismatch there
with matching bundle hashes means a different Node, not a different verifier.
A working tree with uncommitted changes under `web/` or `core/src` is recorded
as `dirty: true` and will not match a CI build.

## A file with no proof

The file people actually arrive with has usually been through a messaging app:
re-encoded, its trailer stripped, its signature gone. The page says *no proof
found* — correctly — and offers to read the pixels for the watermark the
capture was sealed with, saying first that it costs a download of about 62 MB.
Three rules hold it in place:

- **A mark is never a verdict.** The verdict card keeps whatever the signature
  layer said. A mark read out of a file with no valid signature is printed in
  its own block, outside the card and in none of the verdict colours, as an
  identifier and nothing more — never *authentic*, never green.
- **Looking it up is the reader's choice.** For a photo, whose mark is the
  whole capture id, the block links it to the registry that issued it, which
  can turn it back into the proof. That is a request to a server, offered and
  never made; the verdict needs none. A clip's mark is a 24-bit id many
  captures share, so it gets no link, and the block says why.
- **Every line says where its evidence comes from**: from the file alone, the
  VCAP transparency log key (our records, not independent), a third-party
  timestamp authority, a public chain via RPC, or a VCAP online lookup this
  page does not make.

When a proof does declare a watermark, the comparison against its signed ids
is the core's (`evaluateWatermark`, inside `verify`) and lands in the verdict
itself as §8's label.

### The detector

Reading a mark out of pixels needs the model, and the model is 34.2 MB.
It is therefore **three artifacts and not one**, none of them in the bundle and
none of them precached:

| file | what it is | when it is fetched |
|---|---|---|
| `detector.json` | the manifest: url, bytes, SHA-256, `model_version`, providers | with the page (a few hundred bytes, cached offline) |
| `detector.js` | the download and the digest check | the first time a file needs it (for a file with no proof, when the reader asks) |
| `detector-runtime.js` + `ort-wasm-simd-threaded.jsep.*` | onnxruntime-web and the layout decoders | after the model's bytes hash to the manifest |

The order is the point: an engine is code, and code that runs before the model
has been checked is code the manifest does not cover. Bytes that hash to
anything else are refused with the two digests printed, and the page is left
exactly as useful as it was — a Playwright test flips one byte of the model in
flight and asserts both.

**A model of your own.** *Advanced → Use a different model* takes a local
`.onnx` file and runs it instead of the pinned build, on the same runtime and
layouts. There is no pin to check it against, so it is not refused for its
digest: the page hashes it, prints the SHA-256, and names every detection it
makes `custom-<first 12 hex of the SHA-256>`, so a verdict never passes it off
as the pinned build. The pinned model is not fetched while it is in place.

The model is VideoSeal's y_256b detector, quantized to int8 (`model_version`
`videoseal-y256b-1`). Frames are decoded by the browser, which applies the
file's orientation, so the mark is read as the image is displayed.

The model's url is **relative**, so it is served from wherever the page is —
today that is `models/` next to the page on our own host, which is what makes
the download same-origin and spares it CORS entirely. Nobody has to fetch it
from us all the same: the digest is what makes the file trustworthy, not the
host, and our model pipeline (not public) reproduces the same bytes, and so
the same digest, from the same pinned inputs. The verification path is unchanged either way — the download happens
only for a file that needs it, never on load, the page is whole without it,
and a verdict never depends on it beyond the watermark label.

**Backends.** `execution_providers` in the manifest is tried in order and the
first session that initialises wins, so a browser with no WebGPU falls back to
WASM SIMD without the reader noticing. The published int8 build asks for
`wasm` alone, because it has no WebGPU kernels for this graph and round-trips
to the CPU inside the session: 1016 ms a frame there against 211–456 ms on
WASM (an internal measurement). Which backend ran is
printed, **with its thread count**, because multi-threaded WASM needs
cross-origin isolation (COOP/COEP) and a timing nobody can place is not a
measurement. The page asks for threads only when the browser admits them —
without isolation `SharedArrayBuffer` is absent and onnxruntime-web silently
uses one, so asking for more would misreport the backend rather than speed it
up.

**What it costs, measured** (M4, Chromium, page and model on the same host).
Cross-origin isolation is the whole difference; the same build, the same
files, one server sending COOP/COEP and one not:

| | 1 thread | 10 threads |
|---|---|---|
| download 34.2 MB, hash it, open a session | 0.73 s | 0.75 s |
| photo, one frame, end to end | 1.76 s | 0.69 s |
| clip, eight frames, end to end | 14.2 s | 6.3 s |

So isolation is worth **2.3–2.6×** and costs nothing here: every file the page
loads is same-origin, and the whole e2e suite passes identically with the
headers on. The download is unaffected, as it should be.

Against the published host rather than a loopback, the same photo took **1.32 s**
and the load **296 s** — because the wire, not the page, is what the first
file that needs the detector pays for, and because that load fetches **more than the model**:
the engine (`ort-wasm-simd-threaded.jsep.wasm`, 27.8 MB) is deferred with it, so
the first use moves about **62 MB**, not 34.2. The 296 s is one observer's route
(88 ms to Helsinki, ~220 kB/s sustained from this machine, against 3.2 MB/s to a
nearby CDN from the same machine and 167 MB/s out of the server); it is a fact
about a link, not about the host, and it is why the page streams the download
with a progress figure instead of blocking on it. A second load costs nothing:
the engine revalidates to a 304 and the model is served `immutable`. That is
why detection is **progressive**: every frame reports as it lands and the
payload is shown as soon as it decodes — for `video-rep-v1` often on the first
frame, since the eight copies inside one message already do much of the work
aggregation was expected to do (an internal measurement, on one clip with no
motion).

**The page reads eight uniformly spaced frames, and on the hardest chain that
survives it needs them.** That count used to be described here as margin; it is
not. On the int8 build published for browsers, crf 36 at 640 px costs 39
flipped bits of 256 aggregated over a single frame — agreement 0.848, *under*
the 0.85 floor — so a one-frame page would answer *watermark not recovered* on
a clip whose id it had decoded correctly. Four frames clear the floor (0.859)
and eight settle it (0.867), which is also where the measurable gain stops: a
ninth frame changes no outcome and costs another model run. An id under the
agreement floor is never shown, partially or otherwise.

**Those eight frames are also decoded one by one, and the page says how many
carried the id.** The id itself still comes from the aggregate, for the reason
above; the count comes from the same frames decoded separately, which costs no
model run because they were inferred separately anyway. It is the only figure
that separates a marked recording from **one genuine frame spliced into
foreign footage**: an unmarked frame abstains rather than dissenting — mean
absolute message logit 0.131 against 11.3 for a marked one — so the averaged
decode is set by any single marked frame and a splice reports the real id at
the agreement of a clean recovery, 0.996 measured. Agreement cannot see that
and is never shown as if it could (§8; `vcap-spec/spec/watermark-robustness-1.0.md`).

The 0.85 floor gates the id and **not** the count (§8, *Which sampled frames
count*). A frame counts when its own decode passes the CRC and yields the id
the clip reported, whatever its own agreement was: the count names no id, and
equality against an id the floor already licensed is the discriminator here —
a chance CRC pass has to land on the one value in 2²⁴ the clip resolved. The
count can never name an id the clip's own answer refused, because a refused
clip reports no id and no count at all. Applying the floor a second time cost
real counts for nothing: on the int8 build the hardest surviving chain is under
the floor from one frame and over it from eight, so a genuine, wholly marked
clip reported **0 of 8** while one spliced frame reported **1 of 8** — the
count ranked the recording below the splice. The count can still be zero when
no frame's checksum held at all, and the page says that in those words rather
than treating a zero as evidence of a splice.

A detection can still come from a file the user already holds instead: the
`watermark` block of a `/v1/verify` response, or what `vcap-verify --watermark`
takes. Nothing signs a detection, so it is worth exactly what the hand
that dropped it is worth — which is what it was worth anyway, since the same
hand dropped the media bytes.

#### Where the watermark stops working

A verifier that only publishes what its detector can read is advertising. The
measured curve of the published model — both break points, what quantization
costs, and the list of what was not measured — is public in
`vcap-spec/spec/watermark-robustness-1.0.md`. The three numbers a reader of
this page needs:

- **A photo reduced to a thumbnail carries no readable mark.** Recovery is
  total through a double re-encode at JPEG quality 40, and **zero** from a
  480 px / quality 30 thumbnail onward. There is no partial answer in between:
  BCH either corrects the block or it does not exist.
- **A clip past crf 36 / 640 px does not decode.** It holds to crf 36 with
  agreement 0.87–0.90; at crf 40 it is at 0.65–0.67 — past what the repetition
  code can correct, and far past what this page is allowed to report.
- **What may be reported off a clip is 38 flipped bits of 256, not 51.** Two
  numbers exist for this channel and only the smaller one is a promise. The
  code *recovers* an id through roughly 51 random flips of 256, about 0.80
  agreement; the floor below lets one be **reported** only through **38 of 256,
  a 14.8 % bit error rate** (0.8516 reportable, 0.8477 refused). The larger
  number is what the code can repair, the smaller is what a reader may rely on,
  and the five points of bit error rate between them are not margin this page
  has. On the int8 build it ships, the hardest surviving chain spends **34 of
  those 38 bits** — about four bits of headroom. Inside the ceiling recovery is
  probable and not certain: roughly three patterns in four at 38 flips, because
  a position whose eight copies split 4–4 ties and loses the checksum. And
  **every one of those failures is a refusal, never a wrong id** — across a
  20 000-pattern sweep per flip count, none returned an id that was not the one
  embedded. At the edge of this channel the page fails by saying less, not by
  naming somebody else's capture.

The first two were measured on three images and one synthetic clip, on
re-encode recipes named after sharing services but not produced by them. The
third is arithmetic on the floor plus a sweep of *uniformly random* flips,
which is a property of the code and not of a codec: a real encoder puts its
errors where its bitrate ran out, in bursts, which is what the layout's
32-position interleave is against and what the sweep does not measure.

**And a clip's `mark_id` is refused below 0.85 agreement, even when its
checksum passes.** `video-rep-v1` protects a 24-bit id with eight bits of CRC,
so a word with no structure left in it passes by chance about once in 256: on
unmarked content the measured rate is 15 passes in 4 329 trials — 0.35 %, on
top of CRC-8's own 1/256 — while `photo-bch-v3` produced no id at all
(an internal measurement). Two device recordings resolved an id
the pixels had never carried, at 0.738 and 0.789, so the verifier applies the
layout's floor (`VIDEO_AGREEMENT_FLOOR`, and
`vcap-spec/spec/watermark-layouts-1.0.md`): under 0.85 it reports **no id and
the agreement figure**, never the id it refused. It is a refusal band and not a
separator — correct ids have been observed at 0.727, below a wrong one at
0.738 — so true answers are refused along with false ones, and that cost is the
rule rather than a flaw in it. Above the floor, a recovered `mark_id` taken
**alone** still says little: 24 bits collide by design, and it is the
signature, not the mark, that identifies a capture.

None of which changes a verdict, because it cannot: a mark read from a file
with no valid signature is an identifier and never a verdict, a mark that is
not — including one the floor refused — is *watermark not recovered*, and the
verdict card keeps the colour the signature layer gave it either way. The failure of a detector is a weaker answer, never an
error and never a red verdict.

#### Running the end-to-end detector tests

They skip unless the model and the marked media are in place, because neither
is in git. The model is published next to the primary page, under the url
`web/src/detector.json` names, and pinned there by SHA-256, so a copy from
anywhere is as good as ours once it hashes to that digest. The marked media
(`web/test/fixtures/marked-*`) is generated by our embedder, which is not
public: without it the detector suite skips, model or not.

```
npm run build --workspace web
mkdir -p web/dist/models
curl -o web/dist/models/detector-videoseal-y256b-1-int8.onnx \
  https://verify.vcap.gregoriogalante.com/models/detector-videoseal-y256b-1-int8.onnx
shasum -a 256 web/dist/models/detector-videoseal-y256b-1-int8.onnx   # must match detector.json
npm run test:e2e --workspace web
```

A host serving these files must send `application/wasm` for the engine's binary
and a JavaScript type for its `.mjs` glue; the test server does, our own host
declares both rather than inheriting them, and a static host that does not will fail to
start a session with no error the user can read. Sending COOP/COEP as well is
optional and worth 2.3–2.6× (above).

## What the core verifies

Trailer and footer (structure first, CRC second), nested trailers, the §3.1
sidecar in the spec's precedence (an intact trailer wins and a sidecar that
differs byte for byte is *sidecar differs*, unless the sidecar does better
over the same bytes — *A sidecar that does better* below; a broken trailer is *corrupted
proof* whatever sits beside it; a sidecar alone is the full verdict over the
whole file, with no label for where the proof came from — the core takes it
as `verify(file, { sidecar })`, the CLI reads `<file>.vcap` next to the file
and the page takes it from a second input, never from a search or a fetch),
a proof carried in C2PA Content Credentials (*Content Credentials* below),
canonical bytes (JPEG: the APP11 segments of the C2PA store and of any JUMBF
box whose type cannot be read stripped, every other JUMBF box kept, as C2PA
hashes it; BMFF untouched), the signed core (`ES256` over `JCS(core)`, P1363,
`key_id` derived), video segment chains over messages, the version policy
(unknown minor: *not evaluated*; unknown major: unsupported), the §8 labels for
absent attachments, and — when present — the `registry` attachment against
trusted log keys (signed tree head, RFC 6962 inclusion, key binding,
*registered after the declared capture*) and
the `anchor` attachment (root recomputed; compared with the chain only through
an injected reader — `rpcChainReader` over a caller's transport — otherwise, or
when the reader throws, *anchoring not verified*), the `timestamp`
attachment (CMS over TSTInfo: imprint = core hash, signed attributes, signature,
chain to the given TSA roots, timeStamping usage, genTime) and the `attestation`
attachment on Android (chain to a pinned Google root, leaf key = `sig.pub`,
weaker of the two security levels, locked device with verified boot, a key
generated in the secure hardware and not imported; revocation through the
frozen `attestation_status` snapshot — signed by a trusted log key over
`"vcap/1.0/attestation-status" ‖ core_hash ‖ JCS(entries) ‖ uint64 BE
fetched_at`, the separator 27 ASCII bytes with no terminator or length, as on
every other message that key signs — or an injected status lookup, read under
§6.2's temporal rule — a revoked certificate is *attestation key revoked*, red,
unless a trusted instant precedes the `revoked_at` the source gives for a
reason that is not a compromise, which is *attestation key revoked after the
capture* with the level standing; when the list was read never dates it). The device key's
own standing is a separate question with a separate label, answered by the log's
signed statement over `"vcap/1.0/status" ‖ key_id ‖ at ‖ tree_size ‖ status`,
whose `at` is checked against the proven instant so a log cannot be quoted out of
context. The `integrity` attachment relays what Play Integrity or App Attest
said about the device, signed by the registry over `core_hash ‖ verdict` — the
verdict sits inside the signed message, so it cannot be relabelled — and it is
a **condition for green**: only a `hardware` verdict from Play Integrity proves
the device intact (*integrity not proven* otherwise, amber). A cap on `failed`
alone let whoever stripped the attachment turn amber into green; as a
condition, deleting evidence can never raise the colour. App Attest never
proves it — Apple says nothing about a jailbreak — so iOS is amber at best. From those the verdict carries `level`:
claimed, proven and the §7 ceiling, with *inconsistent claim* when the claim
exceeds the evidence. X.509 and CMS are read with `asn1js` over WebCrypto (RSA
PKCS#1 v1.5 and ECDSA with SHA-256/384/512). Besides synthetic chains, the tests
run a chain minted by real hardware (`core/test/fixtures/`, dumped
from a real phone): five certificates under Remote Key Provisioning
down to the pinned 2025 Google root, clock pinned to capture time.

Verdict vocabulary is the spec's eight outcomes: `authentic`, `verified_clip`,
`frames_not_compared`, `tampered`, `nested_proof`, `corrupted_proof`,
`no_proof_found`, `unsupported_format_version`.

### Segments are bound to the file, not to the proof

A video segment counts as verified only when the container yields exactly one
GOP whose vcap SEI carries that index and the proof's `capture_id`, and the
GOP's recomputed `content_hash` matches the signed one. The SEI is unsigned, so
it locates and never proves, and once one GOP names the capture every GOP
accounts for itself in decode order: a GOP with no vcap SEI, one naming another
capture or an index the proof does not sign, more than one vcap SEI in a GOP,
an index carried twice, indices not strictly increasing, a vcap SEI that is not
exactly one 36-byte message, or NAL framing that does not tile its sample are
**tampered** — and the verdict still reports which segments did verify.
Every proof that carries `segments` — every video proof — must carry
`media.presentation`, which binds how its frames are shown (parameter sets,
`clap`/`pasp`/`colr`, the `tkhd` matrix and display size); a core without it
is missing a required field and reads **no proof found**, the original as much
as any clip. A clip — a file that is not the original — is a *verified clip*
only when it presents its frames as signed and has one video track, at most
one audio track and nothing else enabled; otherwise it is *frames not
compared* with *presentation differs* or *tracks not bound*. The audio
sample entry's `esds` is part of that presentation, so a changed sample rate
is *presentation differs* too.

Every video proof must also carry `media.timing` (`video_timescale`,
`audio_timescale` when there is audio, `root`) and a `timing` hash in every
`segments[]` entry; without either it reads **no proof found**. Each entry
hashes its segment's timing record — the video samples' DTS and `ctts`
offsets from the IDR, the last sample's end, and the assigned audio frames'
DTS and durations, in each track's `mdhd` timescale — and `root` hashes the
entries in index order. With every entry present the root is recomputed, and
a mismatch is **tampered**. On a clip each verified segment's record is read
back, converted to the signed timescales (exactly, or not at all), and
compared; a record that differs, a proof missing an entry, or a media edit
that trims inside a located segment is *frames not compared* with *timing
differs*. On an original a root its own segments do not reproduce is
*authentic* with *timing differs*, capped amber. The port follows
`tools/src/timing.ts` of vcap-spec (`core/src/timing.ts`).

Segment boundaries are the IDRs in the samples, never `stss`. With nothing
located (no GOP names the capture, not ISO-BMFF, an edit list with more than
one edit after the leading delay or a rate change, recomputation off) there is no
segment credit and `segments.verified` is empty: where `media.hash` matches the
whole file is the sealed bytes and stays *authentic*; where it does not, the
outcome is **`frames_not_compared`**, amber — the signatures hold, nothing ties
them to these frames — never *verified clip*. A proof lifted onto unrelated
bytes used to read *verified clip*.

The proof level follows §7 of corpus 8.0.0: green needs a timestamp token or a
verified anchor for the instant (the device clock alone is amber, *no trusted
time*; a missing one is *capture time not declared*); an Android chain must
have CA issuers with `keyCertSign` and the attestation extension in the leaf
only (else *attestation evidence invalid*), a key whose hardware-enforced
`origin` is not `GENERATED` proves no level, a leaf that is not `sig.pub` is
*tampered*, and the leaf's `attestationApplicationId` is compared with the
`app_signing_digests` a trusted log declares (*attestation app not admitted* /
*not checked*); a revoked chain certificate is red unless a trusted instant
precedes the source's `revoked_at` for a reason that is not a compromise; iOS
`secureEnclave` comes only from a registry leaf, *level from registry records*;
green needs a valid Play Integrity `hardware` verdict on an Android proof
(*integrity not proven* otherwise), and a valid `failed` is shown as *integrity
failed*. Every registry countersignature, and the log's online answer about the
device key, is checked under the key of the log the `registry` attachment
names, never under whichever trusted key verifies; and that answer is asked
about the proven instant only when a token or an anchor proved it, otherwise
about the verifier's own clock.

`verify` never throws on its input: every parser bounds its reads and counts,
and a top-level guard turns anything that still escapes into *no proof found*
(no proof object read) or *corrupted proof* (one was), with the reason.

### The verdict's colour

The outcome says whether the file verifies; §7's `level.ceiling` says how far
the evidence reaches, and **the ceiling is the verdict's light**. The page
colours the card with the stricter of the two — the outcome's own colour
(tampered, corrupted and nested red, clip and frames-not-compared amber, no
proof and unsupported grey) and the ceiling — so it never paints greener than the core allows: an
*authentic* file with a session key, or a key the log never saw, is an amber
card, never green. The headline, the sentence and the reasons on the card are
the core's (`summarize`), so every surface that shows a verdict says the same
thing. Under the §8 title it prints the ceiling and the §7 labels
that set it, in the core's words (`ceilingLabels`), e.g. *amber · origin not
hardware-attested · key not in transparency log*; the headline above says
*Intact, not fully proven*, because *Verified* is green's alone. The CLI's `ceiling` line names the
same labels. A verdict the core returns before §7 (tampered, no proof) has no
level and keeps its outcome's colour.

## Content Credentials

A file may come with a C2PA manifest store, and a store may carry the vcap
proof as the assertion `io.github.vcap-org.vcap.proof` — a JUMBF JSON box
holding the proof exactly as a trailer holds it (`vcap-spec`,
`c2pa-interop-1.0.md` §2.1). The verifier reads the store **for that proof and
for nothing else**. It is a carrier, never a verdict.

**What is read** (`core/src/carrier.ts`, over `jumbf.ts` and `cbor.ts`):

- **Where the store is.** JPEG: APP11 packets with CI `JP`, grouped by box
  instance (En) and reassembled in file order, Z = 1, 2, 3 …; a broken sequence
  is a store that cannot be read. ISO-BMFF: a top-level `uuid` box of the C2PA
  type with purpose `manifest`, `original` or `update`, past its 8-byte merkle
  offset. When the file embeds none, a `.c2pa` store the reader hands over —
  `verify(file, { c2paStore })`, `vcap-verify --c2pa`, the page's *Advanced*
  input — and never one that is looked for or fetched. More than one embedded
  store is no store at all.
- **Which copy is the proof**, §3.1's precedence with the store in it: an
  intact trailer; a trailer whose CRC fails is *corrupted proof* whatever the
  store holds; a footer of another major is *unsupported format version* (both
  unless a sidecar does better without that trailer, below); with
  no footer, the active manifest (the store's last, depth 0), then the sidecar,
  then the nearest proof up the `parentOf` ingredient chain, depth 1 to 16,
  never the same manifest twice. `componentOf` and `inputTo` are never
  followed. A copy in a manifest that is not the same proof as
  `JCS(parse(a)) == JCS(parse(b))` is *manifest copy differs* — as JCS because
  a C2PA writer re-serializes the JSON it is given; trailer and sidecar keep
  the byte rule.
- **A sidecar beside a different depth-0 proof** (corpus 6.1.0): both are
  judged, and their outcomes ranked — *authentic* above *verified clip* above
  *frames not compared* above everything else, which ranks equal. The sidecar
  decides only when it ranks strictly above: its verdict, `proof_source`
  `sidecar`, labelled *manifest copy differs*. On a tie the depth-0 proof
  stands, with *sidecar differs*. Outcomes, never ceilings, are ranked: a
  sidecar stripped of a `revoked` attachment must not beat the manifest's
  complete copy. The reason is that a manifest is authenticated to nobody here
  and, on a JPEG, sits outside the canonical bytes: anyone can add one carrying
  a foreign proof beside a genuine file and its sidecar, and a depth-0 proof
  that always won turned that into *tampered*. Nothing is gained that deleting
  the manifest would not give. `vcap-verify extract` verifies nothing, so it
  ranks nothing: it prints the depth-0 proof, with *sidecar differs*.
- **A sidecar beside a different trailer** (corpus 6.2.0): the same rule, at
  §3.1 step 1. A trailer with a valid CRC proves nothing about which file it
  was sealed with, so anyone can append one carrying another capture's proof
  to a trailer-stripped genuine file next to its sidecar. Both proofs are
  judged over the same canonical bytes, the file without the trailer, and
  ranked as above: the sidecar decides only by ranking strictly above, its
  verdict then labelled *trailer copy differs*, `proof_source` `sidecar`, and
  the active manifest's copy, if any, compared with the sidecar's proof
  instead. On a tie the trailer stands, with *sidecar differs*. A sidecar
  identical to the trailer changes nothing; a nested trailer is outside the
  rule. The page and the CLI name the sidecar as where the proof was read
  whenever it outranked a trailer.
- **A sidecar beside an unreadable footer** (corpus 8.0.0): the last 16 bytes
  carry `VCAP` but are no footer this verifier can use — the CRC fails, the
  major is not 1, or the size describes no trailer. Such a footer is no more
  the file's than a valid one, and anyone can append it to a stripped genuine
  file beside its sidecar. With a sidecar, the footer's span is set aside
  (`unreadableTrailerStart` in `core/src/trailer.ts`): `8 + payload_len + 16`
  bytes, `payload_len` read at its v1 position whatever the major, when they
  fit and start with a `free` box header of that size, otherwise the 16-byte
  footer alone. The sidecar is judged over what remains, whole, as a sidecar
  is; one trailer is removed and never two, so a broken footer appended after
  an intact trailer is not peeled back to it. It decides only by ranking
  strictly above the footer's verdict — *corrupted proof*, *unsupported format
  version*, or the whole-file reading — and is then labelled *trailer
  unreadable*, `proof_source` `sidecar`; on a tie the footer's verdict stands.
  A C2PA store is not a sidecar and gains nothing here.
- **What counts as the assertion**: one box under exactly that label (`__n`
  instances are ignored, two boxes under the label are neither), listed by its
  claim (`created_assertions`, `gathered_assertions`, or a v1 claim's
  `assertions`), a JSON box whose description toggles are `0x03` or `0x13`
  with a `c2sh` salt. A redaction — named in a later claim's
  `redacted_assertions`, or the box replaced by the redaction UUID box — is
  absence, and the chain goes on past it. Standard, update and legacy `c2md`
  manifests are read; a compressed one is not evaluated.
- **The verdict over it.** A proof from the active manifest is judged like a
  sidecar: the whole received file, *authentic* when `media.hash` matches, §5
  locating, *verified clip* or *tampered* when it does not. A proof from
  further up the chain is a **source capture's**: over bytes it does not fit,
  the verdict is *no proof found* with the reason *Content Credentials carry the
  proof of a source capture*, the source's `core_hash` still named, never
  *tampered* — an edit C2PA declares is not accused. `proof_source`
  (`{ kind, manifest?, depth? }`) says where the proof was read and is a
  diagnostic, never a label; `frames_name_capture` says whether a clip's GOPs
  name the capture, a hint and never evidence.
- **Two mechanical facts about vcap's own bytes**: *manifest copy differs*, and
  *Content Credentials sealed with the capture* — on ISO-BMFF, the store box
  sits inside the bytes `media.hash` covers and they match.

**What is not checked, at all:** the C2PA claim signature (COSE), the signer's
certificate, the C2PA trust list, time-stamps and OCSP, hashed URIs, the hard
binding (`c2pa.hash.data`, `c2pa.hash.bmff.v3`), actions, ingredients' own
validation results and soft bindings. So this verifier never says who made a
file's Content Credentials or whether they hold: the page shows the store in a
**lane of its own**, beside the verdict card and never inside it, in none of
the verdict's colours, every row sourced *Content Credentials, signature not
checked*, and nothing in it reaches the outcome, a label or the ceiling. A
C2PA validator answers the other questions, over a different set of bytes
(`c2pa-interop-1.0.md` §3), and the two can disagree without either being
wrong.

Reading a store is bounded parsing and no cryptography: no wasm, no worker and
no request, so the page's Content-Security-Policy is unchanged. A store that
cannot be read is `content_credentials.unread` with the reason, never an
exception; `core/test/carrier.test.ts`, `jumbf.test.ts` and `cbor.test.ts`
build every store byte by byte — truncated boxes, lengths past the file,
cycles, repeated labels, both redactions — with no C2PA tool involved.

## Conformance: which corpus, and how many vectors

This repository's verdicts are checked against the `vcap-spec` vector corpus,
and the claim is only worth what it names. Today that is **corpus 8.0.0, 193
vectors** (manifest `3073891fab1d…`); directory names and kinds are checked
against the manifest, not only their count:

| Runner | Vectors | Corpus |
|---|---|---|
| `core/test/conformance.test.ts` | all of them, every `kind` | `vectors/VERSION` of the `spec` submodule, count pinned to `vectors/MANIFEST.json` |
| `cli/test/cli.test.ts` | the `file` and `container` vectors — the CLI takes a file, so `segments` and `jcs` have nothing to hand it | same corpus, count pinned to the manifest's count of those two kinds |
| `web/test/offline.spec.ts` | a hand-picked few, in a real browser with the network gone | the same snapshot |

Two rules, and they are the point of the table:

- **The count is pinned, not floored.** A floor (`>= 84`) passes while the
  corpus shrinks under it. Both suites compare against `MANIFEST.json` and fail
  on inequality, which also fails when the submodule is left behind a newer
  corpus — adopting new vectors is then a deliberate bump.
- **A run of zero vectors is a failure, never a pass.** `core/test/corpus.ts`
  throws on a missing or empty corpus instead of handing back an empty list, so
  no loop here can be green for having no body. `vcap-spec/vectors/CONFORMANCE.md`
  is the same rule written for implementations that are not ours.

A vector that keeps a C2PA store beside its file (`*.c2pa`) has it handed over
as the reader's store, the way the CLI's `--c2pa` and the page's input take
one; a `c2pa` block in `expected.json` states what a C2PA validator should
report about the same file and is not compared here, because no C2PA state is
part of this verdict, and neither is `writer`, which is for writer suites.

The snapshot in `core/vectors` is kept byte-equal to the submodule by
`vectors-sync.mjs` (`npm run vectors:check`, run in CI), so a checkout without
the submodule still runs the vectors — but never *no* vectors.

## Project documentation

This repository is code only. The plan, the decision log and the product
context live in the project workspace, outside this repo and not public;
`AGENTS.md` here carries everything a contributor to *this* repository needs.

## Product invariants

These hold for every line of code in every repository:

- **The verification path never contains one of our servers.** If a component
  becomes necessary to produce a verdict, that is a design error.
- **Server registration is always optional**: capturing and verifying work with
  no account and no network.
- **A watermark alone is never a green verdict**: without a valid signature it is
  "origin traced", not "authentic".
- **A missing field yields a weaker verdict, not an error**: no timestamp means
  "no trusted time", and the verifier says so.
- Failures are published alongside successes.
- Location is never "guaranteed": the reached level is declared
  (declared, corroborated, authenticated).

Naming, the definition of done and the language rule are in `AGENTS.md`, once.

## License

MIT (`LICENSE`), like `vcap-spec`: a verifier anyone can audit, run and embed
is the promise. Copyright holder "the vcap authors" until a legal
entity exists to hold it.

