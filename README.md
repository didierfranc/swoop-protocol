# Swoop protocol

**Status: draft**, open to change.

Swoop sends files, folders and text directly between two nearby devices. There is no server and no account. This document is enough to write a compatible implementation.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

| To understand | To implement | To check |
|---|---|---|
| [1. Overview](#1-overview) | [3. Identity](#3-identity) | [11. Performance](#11-performance) |
| [2. Threat model](#2-threat-model) | [4. Discovery](#4-discovery) | [A. Test vectors](#appendix-a-test-vectors) |
| [12. Design notes](#12-design-notes) | [5. Connection](#5-connection) | [B. Hostile cases](#appendix-b-hostile-cases) |
| | [6. Becoming ready](#6-becoming-ready) | |
| | [7. Pairing](#7-pairing) | |
| | [8. Transfer](#8-transfer) | |
| | [9. Bluetooth presence](#9-bluetooth-presence-optional) | |
| | [10. Forgetting a device](#10-forgetting-a-device) | |

## 1. Overview

1. A device announces itself on the local network with DNS-SD.
2. The sender opens a TCP connection. TLS 1.3 starts at the first byte, and both sides present a self-signed certificate.
3. Both sides exchange a `hello` that describes no content.
4. If they are not paired, the receiver's user is asked first. If they agree, the receiver shows a 6-digit PIN, and the user types it on the sender (SPAKE2).
5. Only then does the sender describe what it wants to send. The receiver's user accepts or declines.
6. The bytes follow, and SHA-256 hashes confirm every file.

Bluetooth LE is optional. It lets a computer reach a phone whose app is in the background (section 9).

**A** is always the sender (TCP client) and **B** the receiver (TCP server).

### The protocols and how they fit together

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart TB
    subgraph find["1. Find a device"]
        direction LR
        BLE["Bluetooth LE, optional<br/>sealed with the link key"] -- "wakes the phone" --> MDNS["DNS-SD, local network<br/>unauthenticated"]
    end
    subgraph trust["2. Know who it is"]
        direction LR
        TLS["TLS 1.3, two certificates<br/>proves the identity key"] --> ID["Device id check<br/>is it the one chosen?"] -- "first time" --> PAIR["SPAKE2 pairing<br/>6-digit PIN"]
    end
    subgraph move["3. Move the content"]
        direction LR
        OFFER["Offer and reply<br/>names, sizes, text"] -- "accepted" --> BYTES["Raw bytes<br/>resumed by 4 MiB chunks"] --> SUMS["Final check<br/>SHA-256 of each file"]
    end
    find --> trust
    trust -- "both sides are paired" --> move
    class find,trust,move box
    class MDNS,BLE net
    class TLS,ID,PAIR sec
    class OFFER,BYTES,SUMS data
    classDef box fill:transparent,stroke:#8892B0
    classDef net fill:#4F6BFF,stroke:#3A50C8,color:#fff
    classDef sec fill:#7A5CFF,stroke:#5B3FD6,color:#fff
    classDef data fill:#0F9D8A,stroke:#0B7568,color:#fff
    classDef stop fill:#D64550,stroke:#A5303A,color:#fff
```

## 2. Threat model

Swoop assumes an attacker who controls the network: they can read, change, inject and block packets, and announce any device.

It protects against:

- reading or changing a transfer;
- receiving content meant for another device, including when the attacker is itself a paired device;
- pairing without seeing the PIN: an attacker gets three guesses out of 1,000,000 on each device, and only each time the user agrees to show a code;
- learning file names, sizes or text without being a paired device;
- identifying a device or reading offers by listening to its Bluetooth traffic.

It does not protect against:

- a compromised device, or a paired device misusing what it was sent;
- a user who reads the PIN to an attacker;
- reading the names and labels of recorded Bluetooth traffic, for an attacker who later extracts the link key from a device (files are not affected);
- blocking: anyone on the network can disrupt discovery or connections;
- recognition on the local network: a visible device announces a stable id, a name and its type, such as Mac, iPhone or PC (section 4);
- an observer estimating the size and time of a transfer.

### What an attacker meets

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    E(["Attacker on the network"])
    E --> T1["Listens to the traffic"] --> D1["TLS 1.3: sees only sizes and timing"]
    E --> T2["Announces a fake device"] --> D2["Id derived from the certificate:<br/>closed before any content"]
    E --> T3["Sits in the middle of a pairing"] --> D3["PIN bound to both certificates:<br/>one guess per attempt"]
    E --> T5["Is a paired device<br/>posing as another"] --> D5["Its id does not match:<br/>closed before any content"]
    E --> T6["Listens to Bluetooth"] --> D6["Sealed values, random tags:<br/>no name, no stable identifier"]
    E --> T4["Guesses PINs"] --> D4["No code without the user,<br/>3 guesses per code"]
    class E stop
    class T1,T2,T3,T4,T5,T6 net
    class D1,D2,D3,D4,D5,D6 sec
    classDef box fill:transparent,stroke:#8892B0
    classDef net fill:#4F6BFF,stroke:#3A50C8,color:#fff
    classDef sec fill:#7A5CFF,stroke:#5B3FD6,color:#fff
    classDef data fill:#0F9D8A,stroke:#0B7568,color:#fff
    classDef stop fill:#D64550,stroke:#A5303A,color:#fff
```

### Where each guarantee comes from

| Guarantee | Mechanism | Section |
|---|---|---|
| Nobody reads or changes the traffic | TLS 1.3 | 5.1 |
| The other side holds the key it claims | TLS client and server certificates | 5.1 |
| The device is the one the user chose | id derived from the certificate, checked before any message | 3, 6.2 |
| Pairing needs the PIN on the screen | SPAKE2, bound to both certificates | 7 |
| Guessing needs the user | no PIN is created until the user agrees | 7.2 |
| Nothing is described too early | no `offer` before the connection is ready | 6 |
| Files arrive whole | SHA-256 of each file before its final name | 8.4 |
| Files stay in their folder | rules for names coming from another device | 8.7 |
| Bluetooth gives nothing away | fresh nonces, sealed values | 9 |

## 3. Identity

At first launch a device creates an ECDSA P-256 key and a self-signed X.509 certificate (ECDSA with SHA-256, CN `Swoop`, valid 20 years).

- **Fingerprint**: SHA-256 of the DER certificate, 32 bytes. This is the identity of a device.
- **Device id**: the first 16 bytes of the fingerprint, in lowercase hexadecimal (32 characters). It is derived, never chosen, so a device cannot claim another one's id.

The private key MUST be readable only by the app or the user's account. It SHOULD be excluded from backups and device migration. A device that loses its key becomes a new device.

For each paired device, an implementation stores the full fingerprint, a name, the operating system and the link key (section 7.4). Link keys are protected like the private key.

### Names

A name is a label chosen by the other device. It proves nothing.

- For a paired device, the app MUST show the stored name, not the one announced over DNS-SD.
- The stored name MAY be updated from a `hello`, once the connection is ready (section 6).
- When several paired devices have the same name, the app MUST make them distinguishable. It SHOULD show each as `Name (5fc9)`, with the first 4 characters of its device id: every device then shows the same thing, and it does not change when one is forgotten.
- If an unpaired device announces the name of a paired one, as stored or as shown, the app MUST show that it is a different, unpaired device. It SHOULD show it as `Name (not paired)`, and its pairing request MUST carry a warning.
- Names are compared without regard to case.
- At first launch, a device MUST NOT use its host name, its model or its owner's name. It takes a random name made of an adjective and an animal, such as `Amber Otter`, drawn uniformly from the lists of appendix C with a cryptographic generator. It keeps that name until the user changes it, and never replaces a name the user chose.
- The app SHOULD show the device's own name on its main screen, since other people look for it.
- Names are at most 64 characters. Control and text-direction characters are removed before display.

## 4. Discovery

DNS-SD service `_swoop._tcp.local.`, default port 53318. The port in the SRV record is the one to use. The instance name is the device name.

| TXT key | Value |
|---|---|
| `id` | device id |
| `name` | device name |
| `os` | type of device, optional: `macos`, `ios`, `ipados` or `windows` |
| `v` | `1`, the protocol number |

Everything here is unauthenticated. A device MUST NOT treat a peer as paired because of its TXT record: the TLS certificate decides.

`os` is there so that people find the right device in a list: the app shows a Mac, iPhone, iPad or PC icon. It is a display hint that anyone can forge:

- For a paired device, the app MUST show the stored type (sections 6.1 and 7.2), not the announced one.
- The hint MUST NOT be stored as the type of a paired device, and no security decision may depend on it.
- A device MAY leave it out. When it is missing or unknown, the app shows a generic icon and everything else works the same.

The announcement MUST NOT contain the model, the system version, the computer's name or the owner's name. Where the implementation chooses the host name in the SRV record, it MUST NOT be the computer's name: `swoop-` followed by the first 8 characters of the device id, for example.

Anyone on the network can therefore see that a Mac, an iPhone or a PC running Swoop is there, and the `id` and `name` let them recognise a device they have already seen. An implementation SHOULD let the user stop being announced. The system itself may reveal more, for example through its other network services or the shape of its TCP packets.

## 5. Connection

### 5.1 TLS

- TLS 1.3 only, ALPN `swoop/1`, SNI `swoop`.
- B MUST request a client certificate and close if there is none.
- 0-RTT data and session resumption MUST be disabled, so that every connection proves both keys again.
- `secp256r1` and `ecdsa_secp256r1_sha256` MUST be supported. `x25519` SHOULD be, and a post-quantum hybrid such as `X25519MLKEM768` MAY be.
- Certificates MUST hold a P-256 key. A side that is presented its own certificate closes the connection.
- X.509 chain, name and date validation do not apply. Each side computes the fingerprint of the certificate the other presented. The TLS stack MUST still verify the handshake signature, which proves possession of the key.
- On very long transfers, keys SHOULD be updated as section 5.5 of RFC 8446 advises, where the TLS stack allows it.
- If ALPN does not give `swoop/1`, the connection is closed. There is no fallback.

### 5.2 Messages

A message is a 4-byte big-endian length followed by that many bytes of UTF-8 JSON. Every message is an object with a string `type`. Unknown keys are ignored. Absent optional values are omitted. Binary values are standard base64 with padding.

Integers are between 0 and 2^53 - 1 unless stated otherwise. A message that is malformed, unexpected at that point, or outside its limits is answered with `error` when possible, and the connection is closed.

### 5.3 Limits

| Limit | Value |
|---|---|
| Message before the connection is ready | 4 KiB |
| Message after the connection is ready | 16 MiB |
| Items in an offer | 200,000 |
| TLS handshake | 15 s |
| Wait for each `hello` | 10 s |
| User's answer to a pairing request | 60 s |
| PIN, from display to a correct code | 60 s |
| User's answer to an offer | 60 s |
| Wait for the whole `offer`, once the connection is ready | 2 min |
| No byte moving during a transfer | 30 s |
| Wait for `start`, `sums` or `done` | 10 min, 2 min, 5 min |

The length is checked before memory is allocated. Sums of sizes MUST use checked arithmetic, and an offer whose total exceeds 2^63 - 1 is invalid.

A receiver SHOULD hold at most 8 connections that are not ready, and at most 2 from one address. When a new one arrives and the limit is reached, it closes the oldest one instead of refusing the newcomer. The connection on which the user agreed to pair does not count and is never closed this way. A paired device can therefore still get in while someone floods the port.

A pairing request or a PIN on screen MUST NOT stop an offer from a paired device from reaching the user.

### 5.4 Errors

```json
{ "type": "error", "code": "busy" }
```

| Code | Meaning |
|---|---|
| `invalid` | malformed or unexpected message |
| `limit` | a limit was exceeded |
| `busy` | the user is already answering another request |
| `pairing_failed` | three wrong codes, or the PIN expired |
| `pairing_refused` | the user declined to pair, or did not answer |
| `storage` | the receiver cannot write the files |

The sender of an `error` closes the connection. An unknown code is treated as a generic failure.

## 6. Becoming ready

No side sends or accepts an `offer` until the connection is **ready**.

The life of a connection, seen from B:

```mermaid
stateDiagram-v2
    direction TB
    [*] --> Hello: TLS is up
    Hello --> Asking: not paired
    Asking --> Code: user agrees
    Code --> Ready: right code
    Hello --> Ready: paired
    Ready --> Moving: offer accepted
    Moving --> [*]: done
```

Any other message, refusal or timeout closes the connection. From the side of A:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart TD
    S["TLS is up: A computes the device id<br/>from B's certificate"] --> Q1{"Is it the device<br/>the user chose?"}
    Q1 -- no --> X["Close, nothing was sent"]
    Q1 -- yes --> H["Exchange hello"]
    H --> Q2{"Same pairing<br/>on both sides?"}
    Q2 -- no --> P["Pair with the PIN"]
    P -- "refused, wrong or expired" --> X2["Close, no content was sent"]
    P -- "both codes verified" --> R["Ready"]
    Q2 -- yes --> R
    R --> O["The offer may be sent"]
    class S,H net
    class P,R sec
    class O data
    class X,X2 stop
    classDef box fill:transparent,stroke:#8892B0
    classDef net fill:#4F6BFF,stroke:#3A50C8,color:#fff
    classDef sec fill:#7A5CFF,stroke:#5B3FD6,color:#fff
    classDef data fill:#0F9D8A,stroke:#0B7568,color:#fff
    classDef stop fill:#D64550,stroke:#A5303A,color:#fff
```

### 6.1 Hello

A sends its `hello` first, then B.

```json
{ "type": "hello", "v": 1, "name": "Amber Otter", "os": "windows", "pairing": "q83vEjRWeJA=" }
```

`os` is `macos`, `ios`, `ipados` or `windows`. Other values are allowed and shown as a generic device. It is present only together with `pairing`, and replaces the stored type once the connection is ready. For a device that is not paired, the app has only the hint of section 4, which it finds by device id.

`pairing` is present only if the fingerprint of this connection is in my list of paired devices. It is the pairing id, computed from the link key of that device (section 7.4). It reveals nothing about the key.

### 6.2 The receiver must be the chosen device

The user chose a device, so A knows the device id it wants. A MUST compute it again from the certificate B presented. If the chosen device is paired, A compares the full fingerprint instead. If they differ, A MUST close the connection before sending its `hello`, and tell the user that the device could not be verified.

This check is separate from pairing. A paired device that announces itself under another device's id fails it.

### 6.3 Pairing decision

The connection is ready if both `pairing` values are present and equal. Otherwise pairing takes place (section 7), and the connection is ready once it succeeds.

Each side MUST decide from its own list:

- A MUST NOT send an offer to a device that is not in its list until it has verified `cB`, whatever B sends.
- B MUST reject any offer from a device that is not in its list until it has verified `cA`.

If one side forgot the other, or if a pairing was interrupted halfway, the two values differ and the devices simply pair again.

## 7. Pairing

SPAKE2-P256-SHA256-HKDF-HMAC (RFC 9382). The PIN never travels, and each attempt lets an attacker test one PIN, no more. Recording an exchange does not help to guess it later.

### 7.1 Parameters

- Group P-256, order n, generator P, cofactor 1. M and N from RFC 9382:
  - `M = 02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f`
  - `N = 03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49`
- The identities are the fingerprints of A and B, taken from the TLS session. A man in the middle has another certificate, so its transcript differs.
- The PIN is 6 uniformly random digits, generated by B with a cryptographic generator.
- `w = HKDF-SHA256(IKM = PIN in ASCII, salt = "swoop/1 pin", info = fpA || fpB, L = 40)`, read as a big-endian integer, mod n.
- A picks x and B picks y, uniform in [1, n-1], fresh for every attempt.
- `pA = w*M + x*P` and `pB = w*N + y*P`.
- `K = x*(pB - w*N)` for A, and `K = y*(pA - w*M)` for B.
- Points are uncompressed SEC1, 65 bytes. A received point MUST be on the curve. If a received point or K is the point at infinity, the attempt fails.
- `TT = len(fpA)||fpA || len(fpB)||fpB || len(pA)||pA || len(pB)||pB || len(K)||K || len(w)||w`. Each `len` is 8 bytes, little-endian. w is 32 bytes, big-endian.
- `Ke || Ka = SHA-256(TT)`, 16 bytes each. Ke gives the link key (section 7.4).
- `KcA || KcB = HKDF-SHA256(IKM = Ka, salt = empty, info = "ConfirmationKeys", L = 32)`, 16 bytes each.
- `cA = HMAC-SHA256(KcA, TT)` and `cB = HMAC-SHA256(KcB, TT)`. They are compared in constant time.

### 7.2 Exchange

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant A as A, sender
    participant B as B, receiver
    Note over A,B: hello, both ways, not paired
    B->>U: Amber Otter wants to pair. Show a code?
    U->>B: Show the code
    B->>U: Shows the PIN, for example 042 137
    B->>A: pair: pB, tries 3
    U->>A: Types the PIN
    A->>B: pair: pA, cA
    alt cA is correct
        Note over B: Stores A and the link key
        B->>A: paired: cB
        Note over A: Verifies cB, stores B and the link key
        Note over A,B: Ready
    else cA is wrong
        B->>A: pair: new pB, tries 2
        Note over A: Asks for the PIN again
    end
```

The PIN itself is never sent. The messages are:

```jsonc
{ "type": "pair", "pB": "...", "tries": 3 }   // B to A
{ "type": "pair", "pA": "...", "cA": "...", "os": "macos" }  // A to B
{ "type": "paired", "cB": "...", "os": "windows" }           // B to A
```

1. B tells its user that a device wants to pair, with the name from its `hello` marked as unverified. B MUST NOT create a PIN, show one or send `pair` before the user agrees. Meanwhile, A asks its user to open Swoop on the other device. A sends nothing until it receives `pair`: anything it sends earlier is `invalid`. If A closes, B removes the request without a message.
2. B shows the PIN and sends `pair`. `tries` counts the attempts left, including this one.
3. The user types the PIN on A, which answers with `pA` and `cA`.
4. If `cA` is correct, B stores A, its `os` included, with the new link key and sends `paired`. A verifies `cB`, then stores B in the same way. If `cB` is wrong, A closes and stores nothing.
5. If `cA` is wrong, or the attempt fails because of a point (section 7.1), B sends a new `pair` with a fresh y, the same PIN and `tries` reduced by one.
6. After three wrong codes, or 60 seconds, B discards the PIN and sends `pairing_failed`. If a wrong code was received, B tells its user.

A MUST also stop after three attempts on a connection, whatever `tries` says. Pairing again replaces the earlier entry.

### 7.3 The user opens the door

A limit on failures alone would be a weapon: anyone on the network could use it up and block pairing for the real user. Here, guesses are limited by the user's consent instead. There is no counter to exhaust and nothing to unlock.

- Every PIN needs its own agreement from the user, given on B for one connection. It cannot be given in advance or remembered.
- A PIN serves one connection. It is discarded when that connection closes.
- Only one PIN exists at a time.
- B lists at most 4 requests at once, and at most one from an address. Further requests get `busy`.
- When the user declines or ignores a request, new requests do not interrupt them for 10 minutes: they appear only inside the app. This is never applied to paired devices.
- A request that A withdraws does not count as declined. After 3 withdrawn requests in 10 minutes, B SHOULD apply the same quiet period, so that asking and leaving is not a way around it.

Each code shown gives an attacker 3 guesses against B, or 3 chances in 1,000,000. If they also stand between the two devices, they get as many against A, since the user types the code there. An attacker who floods B with requests can annoy the user and delay a pairing while the flood lasts. They learn nothing, and pairing works again as soon as they stop.

### 7.4 Link key and pairing id

Pairing gives both devices the same 32-byte secret, which never travels:

- `link key = HKDF-SHA256(IKM = Ke, salt = empty, info = "swoop/1 link" || fpA || fpB, L = 32)`
- `pairing id = SHA-256("swoop/1 pairing" || 0x00 || link key)`, first 8 bytes

A and B keep the roles they had during pairing, whichever sends later. The link key protects Bluetooth (section 9). The pairing id tells both sides, in `hello`, that they remember the same pairing. It is not a proof of identity: TLS provides that.

## 8. Transfer

```mermaid
sequenceDiagram
    autonumber
    participant A as A, sender
    actor U as User of B
    participant B as B, receiver
    rect rgba(122, 92, 255, 0.15)
        Note over A,B: TLS 1.3, certificates on both sides
        A->>B: hello
        B->>A: hello
        opt One side does not know the other
            Note over A,B: Pairing with the PIN, section 7
        end
    end
    rect rgba(15, 157, 138, 0.15)
        A->>B: offer: names, sizes, text
        B->>U: Accept or decline?
        U->>B: Accept
        B->>A: reply: accept, what is already here
        A->>B: start: where each file begins
        loop Each file that is not skipped
            A->>B: raw bytes
        end
        opt B stops the transfer
            B->>A: cancel
        end
        A->>B: sums: SHA-256 of each file
        Note over B: Compares, then gives the files their final names
        B->>A: done
    end
```

### 8.1 Offer

```jsonc
{ "type": "offer",
  "wake": "5f0c...",                  // only after a Bluetooth wake (9.5)
  "items": [
    { "kind": "dir",  "path": "Holidays" },
    { "kind": "file", "path": "Holidays/beach.jpg", "size": 3100000, "mtime": 1766280000 },
    { "kind": "file", "path": "notes.txt", "size": 120, "mtime": 1766280000 },
    { "kind": "text", "text": "https://example.com" }
  ] }
```

- `path`: relative, separated by `/`, in Unicode NFC, at most 32 components. A file sent on its own has one component. A component contains neither `/` nor `\`: the sender replaces them with `_`. Two files or folders with the same name, chosen in different places, get different paths, for example `a.jpg` and `a (1).jpg`.
- `size`: bytes, required for a file.
- `mtime`: modification time in whole Unix seconds, rounded down. It may be negative. Without it, the file cannot be resumed.
- `kind`: an unknown kind, or the same `path` twice, makes the offer invalid.
- `dir`: creates a folder. The sender lists each folder, empty ones included, parents first.
- Files are identified below by `i`, their index among the `file` items, from 0.
- The sender does not follow symbolic links or aliases.
- A selection that would exceed the limits of section 5.3 is refused, or split into several offers, before connecting.

### 8.2 Reply

```jsonc
{ "type": "reply", "accept": true,
  "resume": [ { "i": 0, "chunks": ["<SHA-256, base64>", "..."] }, { "i": 2, "done": true } ] }
```

A refusal, or no answer after 60 seconds, is `{ "type": "reply", "accept": false }`. Resume information is only given with an acceptance.

Before accepting, B SHOULD check that the disk has room for what remains to be received. While the user decides, A sends nothing. If A closes the connection, B removes the prompt.

### 8.3 Start and bytes

```json
{ "type": "start", "files": [ { "i": 0, "offset": 8388608 }, { "i": 2, "skip": true } ] }
```

`start` is always sent, and lists only the files that are skipped or that do not begin at 0. The raw bytes follow with no framing: each file that is not skipped, in order, from its offset to its size.

B MUST check every entry, and close with `invalid` if:

- `i` is out of range or appears twice;
- `skip` is set for a file B did not report as `done`;
- `offset` is not a multiple of 4 MiB, exceeds the file size, or goes past the chunks B reported.

If a file becomes shorter than announced, A closes the connection.

### 8.4 Sums and done

```jsonc
{ "type": "sums", "sha256": ["9f86...", null] }   // one per file, lowercase hex, null if skipped
{ "type": "done", "ok": true }                    // or "ok": false, "bad": [3]
```

Both sides hash the whole file, including the part that was already there. B gives a file its final name only if the hashes match. Files that do not match are deleted and listed in `bad`. A missing or `null` hash for a file that was not skipped counts as a mismatch.

### 8.5 Cancel

B may send `{ "type": "cancel" }` at any time after `start`. A therefore keeps reading while it sends. On `cancel`, A stops and does not offer to resume.

After sending `cancel`, B discards incoming bytes until A closes or 3 seconds pass, so that a TCP reset does not destroy the message. If a write fails, A waits up to 1.5 seconds for a pending `cancel`. B then deletes this transfer's partial files.

A cancels by closing the connection. B treats this as an interruption.

### 8.6 Resuming

After an interruption, B keeps the partial files and a journal for that sender's fingerprint, for 7 days. A file matches the journal if `path`, `size` and `mtime` are all equal.

- A partial file is reported with the SHA-256 of each whole 4 MiB chunk (4,194,304 bytes) known to be on disk, in base64. Only the hashes in `sums` are hexadecimal.
- If the `reply` would exceed 16 MiB, B reports fewer chunks, always from the start of a file.
- A compares these with its own chunks and starts after the last one of the matching prefix.
- A file that is complete and verified is reported as `done`. A skips it.
- B truncates the partial file to the offset before writing.

A journal is only ever used for the fingerprint that created it.

Example: a 22 MiB file, interrupted after 14 MiB.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart TB
    subgraph have["Already on B"]
        direction LR
        C0["chunk 0<br/>4 MiB, same hash"] --- C1["chunk 1<br/>4 MiB, same hash"] --- C2["chunk 2<br/>4 MiB, same hash"]
    end
    subgraph send["Sent again or for the first time"]
        direction LR
        C3["2 MiB of chunk 3<br/>incomplete, dropped"] --- C4["the rest<br/>up to 22 MiB"]
    end
    have == "A starts at offset 12 MiB" ==> send
    class have,send box
    class C0,C1,C2 data
    class C3,C4 net
    classDef box fill:transparent,stroke:#8892B0
    classDef net fill:#4F6BFF,stroke:#3A50C8,color:#fff
    classDef sec fill:#7A5CFF,stroke:#5B3FD6,color:#fff
    classDef data fill:#0F9D8A,stroke:#0B7568,color:#fff
    classDef stop fill:#D64550,stroke:#A5303A,color:#fff
```

### 8.7 Writing files safely

Every name comes from another device. B MUST:

- split `path` on both `/` and `\`, and drop empty, `.` and `..` components;
- remove control characters, text-direction characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and characters the file system forbids;
- rename names reserved by the system, such as `CON`, `NUL`, `COM1` to `COM9` and `LPT1` to `LPT9` on Windows, with or without an extension;
- shorten names that are too long for the file system, keeping the extension;
- never write outside the receive folder, nor follow a link found inside it;
- never replace an existing file or merge into an existing folder: a suffix such as ` (1)` is added to the first component, the same for everything under it;
- treat names as equal when the file system does, for example `a.txt` and `A.txt`, and add a suffix there too;
- write to a temporary name until the file is verified;
- mark files as coming from another device where the system supports it;
- never give a received file permission to run, nor launch a received program from the app, including one inside a folder or bundle.

A link in a received text is opened only on the user's action, and only if it is `http` or `https`.

## 9. Bluetooth presence (optional)

A phone cannot listen on the network while its app is in the background. Bluetooth LE lets paired computers list it and ask it to come forward. Files never travel over Bluetooth.

Both devices need the same link key, and so must have paired over the network first. Nothing that identifies a device or an offer is sent in clear. A nearby observer learns that Swoop is present.

### 9.1 Service

The computer is the peripheral and the phone the central. The advertisement holds only the service UUID `8E6F2A41-5C1B-4D2E-9B7A-53574F4F5100`. Characteristics are `8E6F2A41-5C1B-4D2E-9B7A-53574F4F51xx`:

| xx | Name | Access | Value |
|---|---|---|---|
| `01` | challenge | read | `0x01` followed by c |
| `02` | auth | write with response | n followed by 16 tags |
| `03` | proof | read | 32 bytes |
| `04` | info | write with response | sealed |
| `05` | wake | notify | `0x01` |
| `06` | offer | read | sealed |
| `07` | reply | write with response | sealed |

A value is at most 512 bytes.

### 9.2 Handshake

`||` is concatenation, and `0x00` a single zero byte. K is a link key.

1. The phone reads `challenge`. The computer generates c, 32 random bytes, at every read that begins at offset 0. This ends any earlier session on that link.
2. The phone generates n, 32 random bytes. For each computer it is paired with, it computes `tag = HMAC-SHA256(K, "swoop/1 ble phone" || 0x00 || c || n)`, truncated to 16 bytes. It writes n and exactly 16 tags in random order, filling the unused ones with random bytes. With more than 16 computers, it changes the selection on each attempt, so that every one of them has its turn.
3. The computer looks for a tag that matches one of its own link keys. This identifies the phone.
4. The phone reads `proof`, which is `HMAC-SHA256(K, "swoop/1 ble computer" || 0x00 || c || n)`. If no tag matched, the computer returns 32 random bytes.
5. The phone compares the proof with each of its keys. If none matches, and every computer has had its turn, it disconnects and ignores that computer until its pairings or link keys change.

Comparisons are constant time.

```mermaid
sequenceDiagram
    autonumber
    participant P as Phone, in the background
    participant C as Computer
    C-->>P: Advertises the service, nothing else
    rect rgba(122, 92, 255, 0.15)
        Note over P,C: Handshake
        P->>C: read challenge
        C->>P: c
        P->>C: auth: n and 16 tags, one per computer or random
        Note over C: One tag matches: this is the phone
        P->>C: read proof
        C->>P: proof
        Note over P: The proof matches: this is the computer
        P->>C: info, sealed: name and system
        P->>C: subscribes to wake
    end
    rect rgba(79, 107, 255, 0.15)
        Note over P,C: Later, the computer's user picks a file
        C->>P: wake
        P->>C: read offer
        C->>P: offer, sealed: wake id and label
        Note over P: Notification: Accept or Decline
    end
    alt Accept
        P-->>C: Visible on the network again
        Note over P,C: Normal transfer over TLS, with the wake id
    else Decline
        P->>C: reply, sealed
    end
```

### 9.3 Sealed values

`Kpc || Kcp = HKDF-SHA256(IKM = K, salt = c || n, info = "swoop/1 ble session", L = 64)`, 32 bytes each. Kpc protects phone to computer, and Kcp computer to phone.

A sealed value is `counter (8 bytes, big-endian) || ciphertext || tag (16 bytes)`, with AES-256-GCM. The nonce is 4 zero bytes followed by the counter. The additional data is the characteristic's name in ASCII. The counter starts at 1 and increases for each new value in that direction. A receiver rejects a counter that is not greater than the last one it accepted.

A value read in several parts MUST stay the same until it has been read in full.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    K["Link key K<br/>32 bytes, from the pairing"] --> M(("K, c, n"))
    N["Nonces of this connection<br/>c from the computer, n from the phone"] --> M
    M -- "HMAC-SHA256" --> T["tag<br/>the phone proves itself"]
    M -- "HMAC-SHA256" --> PR["proof<br/>the computer proves itself"]
    M -- "HKDF-SHA256" --> K1["Kpc<br/>seals info and reply"]
    M -- "HKDF-SHA256" --> K2["Kcp<br/>seals offer"]
    class K,M sec
    class N net
    class T,PR,K1,K2 data
    classDef box fill:transparent,stroke:#8892B0
    classDef net fill:#4F6BFF,stroke:#3A50C8,color:#fff
    classDef sec fill:#7A5CFF,stroke:#5B3FD6,color:#fff
    classDef data fill:#0F9D8A,stroke:#0B7568,color:#fff
    classDef stop fill:#D64550,stroke:#A5303A,color:#fff
```

### 9.4 Listing the phone

The phone writes `info`, sealed `{ "name": "iPhone", "os": "ios" }`, then subscribes to `wake`. The computer lists the phone once `info` opens correctly and the phone is subscribed. It stops when the phone disconnects, unsubscribes or is forgotten.

Its device id comes from the paired entry of the link key. If the same device is also visible on the network, it is shown once.

### 9.5 Waking the phone

1. The computer keeps what the user chose, and prepares `offer`: sealed `{ "wake": "<16 random bytes, in lowercase hexadecimal>", "what": "IMG_0005.jpeg", "files": 1, "size": 3100000 }`. `what` is a short label of at most 80 characters, shortened further, never in the middle of a character, if the value would exceed 512 bytes. The phone MUST NOT expect it to equal a file name. `files` and `size` are the number of files and their total size.
2. It notifies `wake`. The notification means only "read `offer`".
3. The phone reads and opens `offer`, then shows a notification with the **stored** name of that computer, the label, the number of files and the size.
4. **Accept** brings the app to the front, and the phone becomes visible on the network. The computer connects and sends a normal `offer` that carries `wake`.
5. **Decline** makes the phone write `reply`, sealed `{ "wake": "...", "accept": false }`.
6. The computer gives up after 180 seconds.

The phone accepts the network offer without asking again only if all of these hold:

- `wake` equals the value the user accepted;
- the fingerprint of the TLS connection is that of the computer whose link key opened the Bluetooth offer;
- the number of files and the total size are those the user was shown;
- the user accepted less than 5 minutes ago;
- the value has not been used before.

Otherwise the usual prompt appears. `what` is only a label written by the computer.

### 9.6 Relaying

An attacker can relay Bluetooth between two distant devices and make a phone look nearby. They cannot read or change what is sealed, and the transfer still needs section 6.

## 10. Forgetting a device

Forgetting a device deletes its fingerprint, link key and resume journal with its partial files. Open connections with it, on the network or over Bluetooth, are closed at once.

It takes effect on this device only. When a device is lost or stolen, it has to be forgotten on each of the others.

## 11. Performance

This section is informative.

### Before the first byte

Two devices that know each other exchange four round trips before the bytes of the first file, not counting the time the user takes to accept. Pairing adds one, not counting the time the user takes to agree and type the PIN.

```mermaid
sequenceDiagram
    participant A as A, sender
    participant B as B, receiver
    A->>B: TCP SYN
    B->>A: TCP SYN-ACK
    Note over A,B: 1 round trip
    A->>B: TLS ClientHello
    B->>A: TLS ServerHello to Finished
    Note over A,B: 2 round trips
    A->>B: hello
    B->>A: hello
    Note over A,B: 3 round trips
    A->>B: offer
    B->>A: reply
    Note over A,B: 4 round trips
    A->>B: start, and the bytes right behind
```

### Overhead

| Part | Cost |
|---|---|
| TLS, with full 16 KiB records | 22 bytes per record, 0.13% |
| Swoop, while the bytes flow | none, they have no framing |
| Final hash | 67 bytes per file |
| Resuming | 47 bytes per 4 MiB chunk already there, 0.001% |

A 16 MiB `reply` can therefore describe about 1.4 TiB of partial files.

### Measurements

These figures were measured on a build of the Swoop app that sends, hashes and writes the bytes as described here, but did not implement this whole document yet. Both ends ran on one Mac (Apple M5 Max, macOS 27, internal SSD, release build) over the loopback interface. They show what the software costs, **not** what a network delivers: Wi-Fi and Ethernet were not measured.

```mermaid
%%{init: {"themeVariables": {"xyChart": {"backgroundColor": "transparent", "plotColorPalette": "#4F6BFF"}}}}%%
xychart-beta
    title "Throughput on one Mac, one 2 GB file"
    x-axis ["SHA-256 alone", "Whole transfer"]
    y-axis "MB/s" 0 --> 3500
    bar [3304, 1769]
```

| Measure | Median | Range | Runs |
|---|---|---|---|
| Whole transfer, one 2 GB file | 1,769 MB/s | 1,619 to 1,916 | 5 |
| SHA-256 alone, one core | 3,304 MB/s | 2,882 to 3,309 | 5 |
| Folder of 1,000 files of 10 KB | 0.76 s | 0.75 to 0.78 | 3 |
| TCP and TLS handshake | 1.1 ms | 1.0 to 3.7 | 50 |
| SPAKE2 computation, one side | 2.8 ms | 2.7 to 2.9 | 50 |

A whole transfer includes the connection, reading, encryption, hashing on both sides, writing to disk and the final check.

## 12. Design notes

This section is informative. It records why the protocol is the way it is, so that a change does not undo a reason.

**Why not trust the network name?** Anyone can announce any name. The id comes from the certificate, so a device that lies about it is caught before the first message.

**Why a PIN and not a comparison of two codes?** People tend to confirm without comparing. A PIN that has to be typed cannot be skipped.

**Why ask before showing the PIN?** The user has to be at the receiver to read the code anyway. One tap there limits an attacker to three guesses, and leaves no lock that they could trigger.

**Why 6 digits?** SPAKE2 allows no offline guessing, so what matters is the number of attempts, not the length.

**Why derive the link key from the pairing?** It is known to both sides at the same moment, never travels, and changes when devices pair again.

**Why are the certificates enough to bind pairing to the connection?** TLS proves that each side holds its key, and SPAKE2 mixes both fingerprints into the PIN. A relay has other fingerprints, so its codes never match. Binding to a TLS exporter as well would add little, and some TLS interfaces do not offer it.

**Why a random name?** A name such as "Anna's iPhone" tells everyone on a public network who is there. `Amber Otter` is as easy to find in a list and to say aloud. It is a label, not a secret: the lists give 4,096 names, and two devices may share one.

**Why announce the type of device?** With random names, the icon is what lets people tell their phone from their computer before pairing. It tells the network little that the system does not already reveal, and a device that is not announced does not reveal it through Swoop.

**Why is the id stable on the network?** Hiding it would promise too much: anyone who connects sees the certificate, and the system often announces the computer's name itself. Not being announced is the honest option, and section 4 asks for it.

**Why no framing around the bytes?** The offer already gives every size. TLS protects the order and the content, and the final hash covers disks and resumed parts.

**Why does Bluetooth not have forward secrecy?** It carries names and labels, never files. The exchange stays at three short steps, which suits a phone woken in the background.

## Appendix A. Test vectors

Hexadecimal. These values were computed by two independent implementations.

### A.1 Pairing

`fpA = SHA-256("swoop test sender")`, `fpB = SHA-256("swoop test receiver")`, PIN `042137`. x and y are SHA-256 of `"swoop test x"` and `"swoop test y"`, mod n.

```
fpA    = 5fc965406440ab5b54051e58b1a9e1f1d399906a0ac2471ed2b930b321b6c9ab
fpB    = 51b037d5501c355d03fa935f3589fd43ee23d3d985cc80356916bd524e3ebaa4
idA    = 5fc965406440ab5b54051e58b1a9e1f1
idB    = 51b037d5501c355d03fa935f3589fd43
w      = 17243a91f80cf73befb06d10e993e64bbc53656350d758e16a88a15e7f2b2a96
x      = 9e99f3d4445bcffa5a3bc07d9529db9ea55631ca3a55747bc94da00c76809291
y      = 033a65b50e071b27a75d56ea6e90e816d0ac230b0c6e95175e094456aea30f4f
pA     = 0448182cc1551f473b5822ada8b62fb43fb51821d2469989c48486a1b79dafa04081a5dd7e3fb17f63332927be1e15816d1c048203fbbfd3c41c84addafe1a1708
pB     = 04e45609ffea42a872bc7a89a5cc110d8d94ec1896a3f52866a6073621466822f3cee114849867dff1e5cfd47b1c03f8f349d79c251d0b9fff2f7727d8825b95a3
K      = 0476e86c45d04807d4baa2c7841702ac5c1ce3ecf32ef17e684936f1a952e059f320e9c5c743eaa274c806a403a0d7b640357b381e63a89ba1b0c14451b416e3f8
hashTT = 3e59c5e632ef764c344cfd9e59bf3825457a7a4ca585a02af54678338a07f96b
Ke     = 3e59c5e632ef764c344cfd9e59bf3825
KcA    = 43fe5df9378a05c9c0bdff80fc8d52fc
KcB    = 7791871e59bde8018d89b399c87943b3
cA     = 2ba132cc63dc5985b54d0f23f221a03d39ef419d459b583e9859f3c244120121
cB     = 4276208d84b51b14f3b19b0a4de68a7b921a0ab243bfbdd05d512820ef7bdad2
link   = 05e9adcacad0270fab578cd27c8979c9fa255ed9a3c0a76800ed6c6230c58446
id     = 7ec15279ce08370a
```

`link` is the link key and `id` the pairing id (section 7.4). RFC 9382 appendix B gives further vectors for the group operations and the key schedule.

### A.2 Bluetooth

K is the bytes `00` to `1f`, c is `20` to `3f`, n is `40` to `5f`.

```
tag    = 123459f60828cf812b8aa72cc4407c51
proof  = 02488491029cafea59606305cf9c3ea9405779934d02ebafe3240682f805c06d
Kpc    = d0510b119509b75208f0a99c805ec849a8e8dd5c532323896908925379881d59
Kcp    = 23379e787b30dc4531a543dbfa65a090314eea0a43aeab087b3724b9d5f6a595
sealed = 00000000000000015320055e91fe36421f7451f0ba104b25011d35cb25e333dd17e5e5b787de1aa4f8fde2bb67d6770dfcd56040
```

`sealed` is the `info` value for `{"name":"iPhone","os":"ios"}` with counter 1.

## Appendix B. Hostile cases

An implementation SHOULD have a test for each of these. The right answer is always to close without a prompt, a file or a leak, unless stated otherwise.

| # | The other side | Expected |
|---|---|---|
| 1 | presents a certificate whose id is not the chosen one | A closes before `hello` |
| 2 | is paired, but announces itself as another paired device | A closes before `hello` |
| 3 | presents no certificate, or my own | closed during or right after TLS |
| 4 | offers no ALPN, or another one | closed, no fallback |
| 5 | skips pairing and sends `reply`, `paired` or a made-up `pairing` | A sends no `offer` |
| 6 | sends `offer` before the connection is ready | B closes, shows nothing |
| 7 | asks to pair, and the user does nothing | no PIN is created, `pairing_refused` after 60 s |
| 8 | sends a wrong `cA` three times | `pairing_failed`, the user is told, a new connection needs a new agreement |
| 9 | sends a point that is not on the curve, or gives K at infinity | the attempt fails |
| 10 | announces a 4 GiB message | closed before memory is allocated |
| 11 | announces sizes whose sum overflows | `invalid`, no crash |
| 12 | uses `../`, `\`, `CON`, or 33 components in a path | cleaned or refused, never outside the folder |
| 13 | sends `A.txt` and `a.txt` in one offer | two files, neither replaced |
| 14 | sends `skip` for a file never received, or an offset past the reported chunks | `invalid` |
| 15 | sends bytes that do not match `sums` | the file is deleted and listed in `bad` |
| 16 | stops sending in the middle | closed after 30 s, partial file kept for resuming |
| 17 | replays a Bluetooth value, or an old counter | rejected |
| 18 | connects with the `wake` of another computer, or with more files than shown | the usual prompt appears |
| 19 | opens hundreds of connections | a paired device can still send |

## Appendix C. Names

A default name is one word of each list, separated by a space. Each list has 64 words.

Adjectives:

```text
Amber Azure Brave Breezy Bright Calm Cheerful Clever Coral Cosmic Cozy Crimson
Crystal Curious Dapper Daring Eager Electric Emerald Fancy Fearless Fluffy
Friendly Frosty Gentle Golden Happy Hazel Honest Indigo Jade Jolly Joyful Kind
Lively Lucky Lunar Magic Mellow Merry Mighty Misty Noble Olive Pearl Playful
Polar Proud Quick Quiet Royal Ruby Silver Sleepy Smiling Snowy Solar Speedy
Sunny Swift Velvet Violet Witty Zesty
```

Animals:

```text
Alpaca Badger Bear Bison Butterfly Capybara Cheetah Chipmunk Condor Corgi Crane
Cricket Dolphin Dragonfly Eagle Falcon Ferret Finch Firefly Flamingo Fox Gazelle
Gecko Giraffe Hamster Hedgehog Heron Hummingbird Ibex Jaguar Kangaroo Kingfisher
Koala Ladybug Lemur Leopard Lion Llama Lynx Meerkat Moose Narwhal Octopus Orca
Otter Owl Panda Parrot Pelican Penguin Puffin Quokka Raven Robin Seahorse Seal
Sparrow Tiger Toucan Turtle Whale Wolf Wombat Zebra
```

## License

This document is © 2026 Didier Franc, licensed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/) (CC BY 4.0).
