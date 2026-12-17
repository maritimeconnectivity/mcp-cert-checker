# MCP Certificate Checker

A browser-based tool for checking X.509 certificates issued under the
[Maritime Connectivity Platform (MCP)](https://maritimeconnectivity.net/).
It verifies that a certificate chains up to a given root, checks revocation
status through OCSP and CRLs, and checks that the certificate's content follows
MCP conventions: MRN formats, ship attributes, and the endorsed key and signature
algorithms.

The certificate handling is written in Go and compiled to WebAssembly, so parsing
and verification run in your browser. Certificates are not uploaded to a server.
The only network requests go to the OCSP responders and CRL distribution points
named in the certificates.

A hosted version is available at <https://cert-validator.maritimeconnectivity.net/>.

## Using the checker

### 1. Provide the certificates

The page has three inputs. For each one you can paste a PEM-encoded certificate
into the text area or load it from a `.pem`, `.crt` or `.cer` file.

| Input                       | Contents                                                     |
|-----------------------------|--------------------------------------------------------------|
| Certificate                 | The end-entity certificate you want to check                 |
| Intermediate CA certificate | The certificate of the MCP Identity Provider that issued it |
| Root CA certificate         | The MCP root CA certificate                                  |

If you have the whole chain in one PEM file, paste or load it into the first
input. The certificates are split across the three inputs in the order they
appear: end-entity first, then intermediate, then root.

### 2. Run a check

| Button                         | What it does                                                                                                                                                                                                  | Needs                       |
|--------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------|
| **Verify Trust Chain**         | Checks that the certificate chains to the root through the intermediate, then checks the certificate's revocation status through OCSP, and checks the intermediate and the root against their CRLs. | All three certificates      |
| **Check Certificate Content**  | Parses the certificate and shows a table of its MCP fields, each marked valid ✅ or invalid ❌. Hover over a ❌ to see why the field failed.                                                                  | Certificate                 |
| **Check OCSP**                 | Asks the OCSP responder named in the certificate whether it is revoked, and checks that the response is signed by the intermediate.                                                                          | Certificate, intermediate   |
| **Check CRL**                  | Downloads the CRL from the certificate's CRL distribution point, checks its signature against the intermediate, and looks for the certificate's serial number.                                                | Certificate, intermediate   |
| **Clear**                      | Reloads the page and clears all inputs.                                                                                                                                                                       |                             |

Results of the chain, OCSP and CRL checks are shown in a pop-up.

Because the OCSP and CRL requests are made from your browser, the responder and
the distribution point must allow cross-origin (CORS) requests. If they don't,
those checks fail even when the certificate is fine.

### What the content check validates

Subject fields:

- **CN** must be present.
- **UID** (the entity's MRN) must be a valid MCP MRN.
- **O** (the organization's MRN) must be a valid MCP MRN, and the entity MRN
  must belong to the same Identity Provider and organization namespace.
- **E**, if present, must look like an email address.
- **C** (country) must be present.

MCP attributes in the Subject Alternative Name, each checked only if present:

- **IMO number**: 7 digits, optionally prefixed with `IMO`.
- **MMSI number**: 9 digits.
- **AIS ship type**: `A` or `B`.
- **Ship MRN**: a valid MCP MRN.
- **MRN**: a valid MCP MRN, equal to the UID.
- **Alternate MRN**: a valid MRN, different from the UID.
- **URL**: a valid URL.
- **Flag state**, **call sign**, **port of register** and **permissions** are
  displayed without further checks.

Cryptography. A pop-up warns you if the certificate does not use:

- an ECDSA public key,
- a 256 or 384 bit key,
- a matching signature algorithm: ECDSA-SHA256 for 256 bit keys, ECDSA-SHA384
  for 384 bit keys.

## Building from source

### Requirements

- [Node.js](https://nodejs.org/) 22.15 or later, with npm 10.9 or later
- [Go](https://go.dev/) 1.26 or later

### Steps

Install the JavaScript dependencies:

```sh
npm install
```

Compile the Go code to WebAssembly. This writes `src/main.wasm` and copies Go's
`wasm_exec.js` loader to `src/wasm_exec.js`:

```sh
npm run build:go
```

Then either start a development server, which opens the app at
<http://localhost:8080> and reloads when the TypeScript or WebAssembly changes:

```sh
npm run serve
```

or build a production bundle into `dist/`, which can be served by any static
web server:

```sh
npm run build
```

Run `npm run build:go` again after changing anything under `src/go/`.

### Project layout

| Path                   | Contents                                                                      |
|------------------------|-------------------------------------------------------------------------------|
| `index.html`           | Page markup; loads and starts the WebAssembly module                          |
| `src/index.ts`         | UI logic and the certificate content checks                                   |
| `src/main.d.ts`        | TypeScript declarations for the functions exported from WebAssembly           |
| `src/go/main.go`       | Certificate parsing, chain verification, and OCSP and CRL checks              |
| `src/go/certificate.go`| The parsed certificate structure                                              |

### Deployment

The GitHub Actions workflow in `.github/workflows/build.yml` builds the project on
every push and pull request. On pushes to `master` it commits the built files to
the `gh-pages` branch, which serves the hosted version.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
