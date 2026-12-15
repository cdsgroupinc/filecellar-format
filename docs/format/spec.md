# FileCellar Repository Format

Version 1.1 · Dec 14, 2026

This document specifies how a FileCellar Repository is laid out on a Destination: its keys, objects and metadata, as FileCellar writes them and as a reader reads them. It is precise enough that an independent reader can list, verify and restore a Repository from this document alone (ADR 0005); FileCellar's open-source reader, `filecellar-reader`, reads it with the same code FileCellar writes it with.

Terms (Repository, Snapshot, Destination, Key epoch, Writer registry and so on) are used exactly as defined in FileCellar's glossary. Decisions referenced as "ADR NNNN" are FileCellar's architecture decisions.

How FileCellar writes a Repository beyond what a reader needs (how it chunks, compresses, wraps keys to its own services, replicates, locks and prunes) isn't part of the public format. Those sections are kept privately under the same numbers, so some numbers are skipped here.

## 1. Conformance and versioning

### 1.1 Conformance language

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as described in RFC 2119. A **writer** is any software that adds objects to a Repository. A **reader** is any software that lists, verifies or restores, including the open-source reader.

### 1.2 Format versions

There is no object that records a version for the whole Repository. Each object carries its own (ADR 0005, amended 6 Dec 2026):

- Packs (§3.4), sealed objects (§2.7, which hold Snapshot manifests and Key epoch records), index segments (§3.6) and kits (§2.8) carry a **major.minor format version** in their header.
- Every encoded payload (a Writer registry, a manifest, a tree, an index segment's payload, a Key epoch record, a kit's payload) carries a **type tag and an object version**.
- A **minor** version only adds: new optional fields, new object types, new attribute namespaces. A reader MUST ignore fields, object types and attribute namespaces it does not understand, unless they are marked **critical**.
- A field marked **critical** MUST be understood to be processed correctly. A reader that does not understand a critical element MUST refuse the object containing it and report which element it needs. It MUST NOT guess, skip silently, or partially restore that object.
- A **major** version, or a new object version, is a breaking change. A reader MUST refuse an object whose major version or object version it doesn't implement, and say so.
- **Support promise.** Every reader release MUST read every earlier major version, forever. Writers write only the current version.
- A Repository is upgraded to a newer version only by its own full key holder, explicitly, never silently as a side effect of reading.

Every object this document describes is at format 1.0, or object version 1, except a recovery kit that carries its cloud copy's storage key (§2.8), which is 1.1.

There is no Repository configuration object. One may be added later as a compatible addition, which a reader that predates it ignores.

## 2. Keys and cryptography

### 2.1 Keys in a Repository

Each Repository has, for each Key epoch (§2.6):

| Key | Kind | Held by | Purpose |
| --- | --- | --- | --- |
| Repository key pair | X25519 | Public half: every writer. Private half: full key holders only | Pack keys and sealed objects are sealed to the public key; only the private key opens them (ADR 0007) |
| ID key | 256-bit symmetric | Every writer | Keyed chunk IDs (§2.4) |
| Index key | 256-bit symmetric | Every writer | Encrypts the chunk index (§3.6), so a writer that can't read can still deduplicate (ADR 0007) |
| Repository signing key | ECDSA P-256, derived from the private key | Full key holders only | Signs the Writer registry and Key epoch records (ADR 0008) |

Each writer additionally has its own **writer signing key** (§2.7), registered in the Writer registry.

- The **Repository key**, the thing a kit holds (§2.8), is the private key, the ID key and the index key of one Key epoch. Because each epoch can open all earlier ones (§2.6), the current Repository key opens the whole history.
- A writer that may add Snapshots but never read holds the public key, the ID key and the index key, plus its own signing key. It never holds the private key.

The ID key is the same across all Key epochs of a Repository (ADR 0011). The index key rotates with each epoch.

X25519 keys can't sign, so each epoch's **Repository signing key** is derived from that epoch's private key rather than stored. Its private scalar is the first value of

```
HKDF-SHA256(epoch private key (32 bytes), salt: Repository ID (16 bytes),
            info: "filecellar repository signing v1" || Key epoch (u32) || counter (u8), 32 bytes)
```

for counter = 0, 1, 2 and so on, that is a valid P-256 private key (read as a big-endian integer, between 1 and the group order minus 1). Anyone holding the Repository key can therefore derive it, nothing extra is wrapped, rotated or recovered, and a reader checks only one kind of signature (§2.7).

**What anchors trust.** Nothing stored in a Repository records the signing key's public half. A reader derives it from the keys a kit gives it (§2.8) and trusts only what verifies with it:

- the Key epoch records it opens back from the kit's epoch, each signed with both epochs' signing keys (§2.6);
- the Writer registry, whose newest version is signed with the current epoch's signing key and whose versions chain (§3.3).

The registry in turn names the writer keys that may sign Snapshots (§3.8). So everything a reader trusts traces back to the kit, never to anything stored beside the Repository: a registry or record that doesn't verify with keys derived from the kit isn't this Repository's, or was altered.

### 2.2 Sealing pack keys

Every pack (§3.4) is encrypted with a fresh, random 256-bit **pack key**. The pack key is sealed to the Repository public key of the current Key epoch with HPKE (RFC 9180) in base mode, using:

- KEM: DHKEM(X25519, HKDF-SHA256)
- KDF: HKDF-SHA256
- AEAD: AES-256-GCM

The sealed pack key, the HPKE encapsulated key, and the Key epoch number are stored in the pack header (§3.4). The HPKE `info` string binds the object type, the Repository ID and the Key epoch:

```
info = "filecellar pack v1" || Repository ID (16 bytes) || Key epoch (u32)
```

The AAD for sealing the pack key is the first 12 bytes of the pack header (magic, version, Key epoch), so the header's version and epoch can't be altered without the unseal failing. Integers in this document are big-endian.

The other encrypted objects are encrypted in one of two ways. Snapshot manifests and Key epoch records are signed, then sealed whole to the epoch's public key with the same HPKE suite, under their own `info` label (§2.7). Index segments are encrypted with AES-256-GCM under the symmetric index key (§3.6). The Writer registry is signed but not encrypted (§3.3).

### 2.3 Encrypting chunks inside a pack

Each chunk in a pack is encrypted separately with AES-256-GCM, so a reader can fetch and decrypt one chunk with a ranged read. The per-chunk key and nonce are derived from the pack key and the chunk's position in the pack (0 for the first chunk) with HKDF-SHA256, salt empty:

```
key || nonce = HKDF-SHA256(pack key, info: "filecellar chunk v1" || position (u32), 44 bytes)
```

The first 32 bytes are the AES-256 key and the last 12 the nonce. Because every chunk in a pack has its own position and every pack has a fresh pack key, no two chunks share a key and nonce pair.

The additional authenticated data for each chunk is its chunk ID, so a chunk cannot be moved to another position or swapped for another one undetected.

**Compression (ADR 0013).** What is encrypted is the chunk's **encoded form**: a codec byte, then the chunk's bytes as that codec stores them.

| Codec | Value | Bytes that follow |
|---|---|---|
| Stored | 0 | The chunk, uncompressed |
| zstd | 1 | One zstd frame (RFC 8878) whose content size is recorded in its header, decompressing to the chunk |

- **Which codec:** the writer's choice, chunk by chunk.
- **The maximum chunk size** is 8 MiB (8,388,608 bytes). No chunk is larger.
- **Refusing:** a reader MUST refuse a codec value it doesn't know, a frame without a content size, anything after the one frame, and a frame that would decompress to more than the maximum chunk size, before decompressing it.
- **Verifying:** after decompressing, the reader verifies the chunk ID against the decompressed bytes (§2.4). A chunk's ID is always over its uncompressed bytes, so deduplication doesn't depend on compression.
- **What storage shows:** a chunk's encrypted length depends on how well it compresses. Lengths are recorded only in each pack's encrypted contents (§3.4), so storage shows only a pack's total size.

### 2.4 Chunk IDs

A chunk's ID is `HMAC-SHA256(ID key, plaintext chunk)`. A reader MUST verify, after decrypting, that the plaintext's HMAC matches the chunk ID it was looking for.

**Chunk IDs MUST NOT appear unencrypted anywhere in storage**: not in object names, not in object metadata, not in pack headers, not in plaintext indexes (ADR 0011). They appear only inside encrypted objects.

### 2.6 Key epochs

A Repository starts in Key epoch 1. A rotation starts epoch N+1: a new X25519 key pair and a new index key; the ID key doesn't change (ADR 0011). Everything written after it is sealed to epoch N+1's public key, the chunk index is written under the new index key, and the Writer registry is signed again under epoch N+1 (§3.3). Nothing already written is re-encrypted.

A **Key epoch record** for N+1 holds epoch N's private key and index key, sealed to epoch N+1's public key. Each record therefore chains back to epoch 1: the current private key opens every earlier epoch, and a key from epoch N opens nothing written in N+1 or later. That is how a kit made before a rotation is retired: it opens only what was written up to its own epoch.

**An Owner change on a Shared Device (ADR 0029)** starts an epoch that doesn't chain back for its readers. Its Key epoch record is sealed not to epoch N+1's public key but to a **history key** made for that rotation alone, which only those who may read the history are given. A reader holding only epoch N+1's key, or a later one's, can't open that record, and so opens nothing written before N+1. Later rotations chain as usual. A reader that finds an epoch record it can't open MUST say that the earlier history isn't available to it, not that the Repository is damaged. A later Snapshot still names chunks and trees written before the change, wherever a file or folder didn't change: such a reader lists those items as held back, and restores the rest. A recovery kit made once its Owner was given the history carries the history keys (§2.8), and an export kit carries the key of the epoch just before each Owner change instead.

**Encoding, object version 1.** The payload is a map, signed as a COSE_Sign1 of kind `"key-epoch"` (§2.7) with epoch N's Repository signing key; that COSE_Sign1 is the payload of a second, of the same kind, signed with epoch N+1's; and the result is sealed (§2.7) to epoch N+1's public key, or to the history key, with N+1 in the sealed header. A reader holding epoch N+1's key (or the history key) opens it, verifies the outer signature with N+1's signing key, takes epoch N's keys from the payload, and verifies the inner signature with the signing key derived from them.

| Key | Field | Value |
|---|---|---|
| 0 | Type tag | `"key-epoch"` |
| 1 | Object version | 1 |
| 2 | Key epoch | The epoch it starts, N+1 (unsigned) |
| 3 | Private key | Epoch N's X25519 private key (32 bytes) |
| 4 | Index key | Epoch N's index key (32 bytes) |

It is stored at `keys/epoch-<N+1, 10 digits>.rec` (§3.9). A reader with epoch K's key opens the records from K down to 2 in turn to hold every earlier epoch's key, and MUST reject a record whose epoch isn't the one it expects, or either of whose signatures doesn't verify. Records for epochs after the kit's are not its to open.

### 2.7 Writer signatures

Writer signing keys are ECDSA P-256 keys, the only signature algorithm the Secure Enclave supports. A Mac's writer key is its Hardware key, held in the Secure Enclave and never exportable; a Linux agent's is a P-256 key it keeps with its Device's keys. Each is registered in the Writer registry (§3.3).

The Repository signing key (§2.1) is also P-256, so every signature in the format is ECDSA P-256 with SHA-256.

Every signed object is a **COSE_Sign1** structure (RFC 9052) carrying its payload inside it (ADR 0012):

- The payload is the object encoded in deterministic CBOR (§3.10).
- The protected header holds the algorithm (ES256, -7), the signer's key ID, and the object kind as the content type.
- The external AAD is `"filecellar " || object kind || Repository ID`, so a signature on one kind of object, or in one Repository, can't be reused for another.
- A **key ID** is the SHA-256 of the public key's SEC1 uncompressed encoding (65 bytes).
- The signature is the raw 64-byte `r || s`, as COSE specifies.

A reader MUST verify the signature before trusting anything in the payload. It MAY decode the payload first to show what the object claims to be.

**Sealing.** Snapshot manifests and Key epoch records are signed first and then sealed: the whole COSE_Sign1 is encrypted with HPKE (as in §2.2) to the public key of the Key epoch it was written in. The signature therefore covers the plaintext, storage shows neither the content nor the signer, and a writer that holds only the public key can still write them. Format 1.0:

| Part | Contents | Size |
|---|---|---|
| Header | `"FCSO"`, major version (u16), minor version (u16), Key epoch (u32) | 12 bytes |
| | HPKE encapsulated key | 32 bytes |
| Sealed | HPKE ciphertext of the COSE_Sign1 bytes, tag included | Varies |

The HPKE `info` is `"filecellar object v1" || Repository ID (16 bytes) || Key epoch (u32) || kind`, and the 12-byte header is the AAD. A reader reads the Key epoch from the header to pick its key, opens the object, then verifies the signature. It MUST reject a sealed object whose major version it doesn't know. The kinds sealed this way are `"manifest"` and `"key-epoch"`; `"writer-registry"` is defined too, for a registry stored sealed (§3.3).

### 2.8 Kits

A reader opens a Repository with a **kit**: a file holding Repository keys, sealed under a secret FileCellar generates and shows once. FileCellar also wraps Repository keys to keys of its own (an Owner's passkeys, the Organization's Platform key), stored as `keys/*.wrap` files (§3.9); those wrappings aren't part of the public format, and a reader ignores them.

**Recovery kit.** The secret is 128 random bits, shown as 26 characters of Crockford's base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, most significant bit first, the last character padded with two zero bits) in groups of four: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`. A reader MUST accept it in either case, with or without dashes and spaces, and read O as 0 and I or L as 1. Because the secret is random, not chosen, it needs no deliberately slow derivation:

```
kit key = HKDF-SHA256(secret (16 bytes), salt: Repository ID, info: "filecellar recovery kit v1" || Key epoch (u32), 32 bytes)
```

| Part | Contents | Size |
|---|---|---|
| Header | `"FCRK"`, major version (u16), minor version (u16), Key epoch (u32), Repository ID (16 bytes), nonce (12 bytes) | 40 bytes |
| Sealed | AES-256-GCM ciphertext under the kit key, with the header as AAD, then the 16-byte tag | Varies |

The sealed payload is a deterministic CBOR map (§3.10): 0 type tag `"recovery-kit"`, 1 object version 1, 2 the private key (32 bytes), 3 the ID key (32 bytes), 4 the index key (32 bytes), all of the Key epoch the header names, and, only in a kit made once the Owner was given the history an Owner change held back (§2.6, ADR 0029), 5 the history keys: an array, by epoch, of maps 0 the epoch the history key opens back from (u32), 1 its private key (32 bytes). A reader that doesn't know field 5 opens the kit as one without it.

**Storage key (format 1.1, #992).** A recovery kit for a Repository in FileCellar-managed storage, made since 14 Dec 2026, also holds 6 its cloud copy's place and a key that only reads it: a map 0 the S3 endpoint (text, an `https://` URL), 1 its region (text), 2 the bucket (text), 3 the Repository's prefix in it (text, the backup source's ID as §3.9 names it, without a trailing `/`), 4 the access key ID (text), 5 the secret access key (text). The bucket is the Organization's own and holds its Repositories alone; the key lists and reads all of it, can't write, delete or change a lock, and doesn't expire, though FileCellar revokes it when a newer kit replaces this one or the Organization leaves FileCellar. A reader reaches the Repository with it, path-style, signing with AWS Signature Version 4 for service `s3` in that region, as it would with credentials of its own. Such a kit's header says minor version 1; one without field 6 says 0. A reader of format 1.0 opens a 1.1 kit as one without field 6, as the rules of §1.2 have it; a reader that knows field 6 opens a 1.0 kit as before, with no storage key. A writer MUST NOT put field 6 in a kit for a Repository anywhere else, such as an Organization's own bucket, whose keys aren't FileCellar's to give.

A secret can't be taken back once seen, so a recovery kit is revoked by moving the Repository to a new Key epoch (§2.6, ADR 0011), not by deleting the kit: it then opens only what was written up to its own epoch.

**Export kit (ADR 0051).** The Export wrapping of every Repository of an Organization leaving FileCellar, in one file kept apart from the Repositories, so a reader opens each of them in the Organization's bucket with the file and its secret alone. The secret is made and shown as a recovery kit's, and keyed the same way, with the Organization in the Repository's place:

```
kit key = HKDF-SHA256(secret (16 bytes), salt: Organization ID (16 bytes), info: "filecellar export kit v1", 32 bytes)
```

| Part | Contents | Size |
|---|---|---|
| Header | `"FCEK"`, major version (u16), minor version (u16), Organization ID (the 16 bytes of its UUID at FileCellar), nonce (12 bytes) | 36 bytes |
| Sealed | AES-256-GCM ciphertext under the kit key, with the header as AAD, then the 16-byte tag | Varies |

The sealed payload is a deterministic CBOR map (§3.10): 0 type tag `"export-kit"`, 1 object version 1, 2 the Organization's ID (text, the UUID the header carries), 3 when it was made (Unix seconds), 4 its Repositories: an array of maps 0 the Repository ID (16 bytes), 1 its Device's name (text), 2 its backup source's ID (16 bytes), which names its prefix in the bucket (§3.9), and 3 its keys: an array of maps 0 the Key epoch (u32), 1 the private key, 2 the ID key, 3 the index key (32 bytes each), the newest epoch's first. The others are the keys of the epoch just before each Owner change (§2.6), which an Emergency recovery's release gives with the newest (ADR 0038): a reader opens the newest epoch's records back to the next Owner change, where the key of the epoch before carries it on, as far as epoch 1. A reader MUST check that the header's Organization ID is the payload's, and that every key of an entry is of its Repository. A reader MUST refuse a recovery kit or an export kit whose major version it doesn't know.

## 3. Repository layout and objects

### 3.1 Object kinds

| Object | Encrypted | Signed by | Mutable |
| --- | --- | --- | --- |
| Writer registry | No (a reader also accepts one sealed, §3.3) | Repository signing key | Replaced by a newer version |
| Key epoch record | Yes, sealed (§2.6, §2.7) | Old and new epochs' Repository signing keys | Immutable |
| Pack | Yes (§3.4) | Not signed; authenticated through chunk IDs | Immutable |
| Chunk index segment | Yes, with the index key (§3.6) | Not signed | Immutable; superseded by later segments |
| Snapshot manifest | Yes, sealed (§2.7) | A registered writer | Immutable |

Every object is immutable once written. "Replacing" an object means writing a new version with a higher number; readers use the newest valid one.

### 3.2 What identifies a Repository

There is no configuration object (§1.2). What a reader needs to know about a Repository it learns this way:

- **The Repository ID** (a random 128-bit value) comes from the kit (§2.8), and is bound into every seal and every signature (§2.2, §2.7). An object of another Repository doesn't open or verify.
- **Format versions** are in each object (§1.2).
- **The Key epochs** are the kit's, and the earlier ones its records open (§2.6). Records for later epochs mean the kit is older than the Repository's newest epoch.
- **The backup source** is the prefix the Repository is stored under (§3.9), which every manifest repeats as its backup source ID (§3.8).
- **The signing key's public half** isn't stored; it is derived from the kit's keys (§2.1).

### 3.3 Writer registry

The Writer registry lists the signing keys allowed to add Snapshots, each with:

- the writer's public key and a description (for example, "Mac, serial C02XXXX");
- the time from which it is valid;
- if revoked, the time of revocation and the **last Snapshot number** the key may have signed (§3.8).

Each version of the registry carries its own version number, one higher than the version it replaces, and the SHA-256 of that previous version's COSE_Sign1 bytes, so the versions form a chain.

Revocation is scoped by time **and by count**. A Snapshot manifest signed by a key is valid only if its time falls inside that key's validity window and, for a revoked key, its writer Snapshot number is no higher than the recorded last number. A Snapshot's time is whatever its signer wrote, so the count is what stops a revoked key from signing backdated Snapshots (ADR 0008). On Succession, the new Mac's Hardware key is added, and the old Mac's key is revoked from that moment at its last Snapshot number, so Snapshots the old Mac signed before then stay valid (ADR 0002).

A reader MUST reject a Snapshot manifest that is:
- unsigned;
- signed by a key not in the registry;
- signed outside the key's validity window;
- signed by a revoked key with a writer Snapshot number above its last number.

If two different manifests on a Destination carry the same writer key and writer Snapshot number, the reader MUST reject both and report possible tampering.

The registry MUST be signed with the Repository signing key of the current Key epoch, and a reader MUST reject a registry that isn't, or whose chain to the previous version doesn't verify. Each earlier version is signed with the signing key of the epoch it was written in. A reader whose keys don't reach epoch 1, because an Owner change held the history back from it (§2.6), can't verify the versions signed before; with no version remembered, it checks the chain from the lowest version its keys verify, and every link after it as above. Every version it accepts is still signed with a key it holds, and the newest with the current epoch's, so this makes nothing forgeable that wasn't. A full writer remembers the highest registry version it has seen and MUST refuse a lower one, so an older registry put back on a Destination can't undo a revocation.

**Encoding, object version 1.** The registry is a COSE_Sign1 object of kind `"writer-registry"` (§2.7) whose payload is a map:

| Key | Field | Value |
|---|---|---|
| 0 | type tag | text, `"writer-registry"` |
| 1 | object version | 1 |
| 2 | registry version | unsigned, starting at 1 |
| 3 | previous (absent in version 1) | SHA-256 of the previous version's COSE_Sign1 bytes |
| 4 | writers | array of maps: 0 public key (SEC1 uncompressed, 65 bytes), 1 description (text), 2 valid from, 3 revoked at (optional), 4 last Snapshot number (present with 3) |

Times are `[seconds, nanoseconds]`, as in trees (§3.7).

**Stored**, at `writers/<registry version, 20 digits>.reg` (§3.9), as the COSE_Sign1 bytes themselves, not encrypted: it names only the writers' public keys and descriptions. A reader also accepts a version stored sealed as an object of kind `"writer-registry"` (§2.7), and opens it before verifying it.

### 3.4 Packs

A pack is a container of encrypted chunks: file content, tree pieces (§3.7) and large attribute values, each stored as a chunk whose ID is the HMAC of its plaintext. FileCellar writes packs of 32 to 64 MB, and keeps tree pieces in packs of their own, but a reader reads any chunk from any pack the index names.

A pack's object name is a random 128-bit ID, never derived from its contents' chunk IDs. Its layout, format 1.0:

| Part | Contents | Size |
|---|---|---|
| Header | `"FCPK"`, major version (u16), minor version (u16), Key epoch (u32) | 12 bytes |
| | HPKE encapsulated key | 32 bytes |
| | Sealed pack key, AES-256-GCM tag included (§2.2) | 48 bytes |
| Chunks | For each chunk in order: AES-256-GCM ciphertext of its encoded form, then 16-byte tag (§2.3) | Varies |
| Contents | AES-256-GCM ciphertext then tag of: chunk count (u32), then per chunk its chunk ID (32 bytes), offset from the start of the pack (u64) and encrypted length (u32) | Varies |
| Trailer | Length of the contents part (u32) | 4 bytes |

The contents are encrypted with the key and nonce from `HKDF-SHA256(pack key, info: "filecellar pack contents v1", 44 bytes)`, split as in §2.3, with the first 12 header bytes as AAD. They let a reader holding the private key rebuild the chunk index from packs alone (§3.6), and keep chunk IDs out of plaintext (§2.4). Offsets count from the start of the pack. A reader MUST reject a pack whose major version it doesn't know, and one whose decrypted contents aren't exactly the count and that many 44-byte entries.

Packs are **per Destination** (ADR 0009). The same chunk may live in different packs on different Destinations. Only Snapshot manifests and the chunks themselves (identified by chunk ID) are the same everywhere.

### 3.6 Chunk index

Each Destination has its own chunk index, mapping chunk ID → (pack ID, offset, length). It is stored as a series of **index segments**, each encrypted with the symmetric index key of the epoch it was written in, not sealed with HPKE: every writer holds the index key, so a writer that can't read anything else can still deduplicate (ADR 0007).

The index exists for deduplication and for locating chunks. It is not authoritative: a reader MAY rebuild it by reading every pack (with the private key), and MUST treat a chunk that fails verification as missing, whatever the index says.

**Segments.** A segment is a list of entries sorted by chunk ID, with a Bloom filter over its chunk IDs, so that a lookup for a chunk the segment doesn't hold almost never reads the entries. Filter size and segment size are the writer's choice.

**Encoding, object version 1.** A segment's payload is a deterministic CBOR map (§3.10):

| Key | Field | Value |
|---|---|---|
| 0 | type tag | text, `"index-segment"` |
| 1 | object version | 1 |
| 2 | writer | the writer's key ID (§2.7) |
| 3 | sequence | unsigned, the writer's own count of segments it has written |
| 4 | written | `[seconds, nanoseconds]` |
| 5 | records | bytes: 60-byte records, strictly ascending by chunk ID |
| 6 | Bloom filter | bytes, at least 8 |
| 7 | supersedes (optional) | array of `[writer, sequence]` pairs naming the segments this one replaces |

- **Records:** each is chunk ID (32 bytes) || pack ID (16) || offset in the pack (u64) || encrypted length (u32), big-endian. A reader MUST refuse a segment whose records aren't whole or aren't strictly ascending.
- **Bloom filter:** it has `8 × length` bits and 7 probes. Probe `i` tests bit `(h1 + i × h2) mod m`, where `h1` and `h2` are the chunk ID's first and second big-endian u64 and `h2` has its low bit set. Bit `b` is bit `b mod 8` of byte `b / 8`. A reader MAY ignore the filter and search the records.

On a Destination, a segment is encrypted with the index key, format 1.0:

| Part | Contents | Size |
|---|---|---|
| Header | `"FCIX"`, major version (u16), minor version (u16), Key epoch (u32), random seed (32 bytes) | 44 bytes |
| Sealed | AES-256-GCM ciphertext of the payload, then 16-byte tag | Varies |

The key and nonce are the 44 bytes of `HKDF-SHA256(index key, salt: seed, info: "filecellar index segment v1" || Repository ID)`, split as in §2.3, and the 44-byte header is the AAD. A reader MUST reject a sealed segment whose major version it doesn't know.

**Which segment wins.** Among segments that no other segment supersedes, a later `written` time wins, then the lower writer key ID, then the higher sequence. The index isn't authoritative, so a reader whose first choice fails verification tries the next segment's location.

**Superseded segments.** A segment that lists others in its field 7 replaces them: a reader ignores any segment that another one present supersedes. Writers merge segments this way as they pile up, and a superseded segment may stay on a Destination long after it's replaced, as Object Lock keeps it until its lock ends; a merge may also name chunks that segments it doesn't supersede name too, and "which segment wins" settles them as for any two segments. Every segment is encrypted with the index key of a Key epoch, which its header names, and a reader opens each with that epoch's index key (§2.6). A segment names only chunks in packs sealed to its own epoch, so a reader whose keys reach back no further than an epoch still finds every chunk of that epoch's Snapshots: a merge takes the segments of one epoch only and is encrypted with that epoch's index key, even when a later epoch is current.

### 3.7 Trees

A tree describes one directory: its entries (§4), sorted by the bytes of their names, compared unsigned, shortest first on a common prefix. Two entries with the same name bytes make the tree invalid.

- A file entry holds its node and the ordered list of chunk IDs of its content.
- A subdirectory entry holds its node, the subdirectory's **tree reference**, and the subdirectory's totals.

A tree is encoded in deterministic CBOR (§3.10). The encoded bytes are then cut into **tree pieces**, each stored as a chunk. A **tree reference** is the ordered list of piece IDs. Almost every directory's tree is a single piece; a very large one becomes several. Where the cuts fall is the writer's choice and doesn't matter to a reader, which joins the pieces in order.

To read a tree, a reader fetches every piece in its reference, verifies each against its ID, joins them in order and decodes the result. An unchanged directory produces the same pieces, and so the same tree reference, in every Snapshot, and is stored once.

**Encoding, object version 1.** A tree is a map:

| Key | Field | Value |
|---|---|---|
| 0 | type tag | text, `"tree"` |
| 1 | object version | 1 |
| 2 | entries | array of entry maps, sorted by name |
| 3 | critical (optional) | array of the entry field keys a reader must understand (§1.2) |

Each entry is a map:

| Key | Field | Value |
|---|---|---|
| 0 | name | bytes, as stored by the filesystem |
| 1 | kind | 0 file, 1 directory, 2 symlink, 3 Cloud-only item (§4.4); 4 and up reserved (§4.1) |
| 2 | size | unsigned |
| 3 | mode | unsigned, the POSIX permission bits |
| 4, 5 | modified, changed | `[seconds, nanoseconds]`, seconds signed, nanoseconds below 10^9 |
| 6 | accessed (optional) | as 4 (§4.1) |
| 7 | born (optional) | as 4 |
| 8, 9 | owner, group | map: 0 numeric ID, 1 account name (optional, text), 2 directory-services UUID (optional, 16 bytes) |
| 10 | content (files) | array of chunk IDs (32 bytes each), in order |
| 11 | tree reference (directories) | array of piece IDs, in order |
| 12 | totals (directories) | map: 0 files, 1 directories, 2 bytes |
| 13 | target (symlinks) | bytes |
| 14 | attributes (optional) | map from attribute name (text, §4.2) to its value: bytes when stored inline, or an array of chunk IDs for a large value |
| 15 | hardlink group (optional) | unsigned (§4.3) |
| 16 | provider (Cloud-only items, optional) | text: the sync service whose placeholder it was, where known (§4.4) |
| 17 | folder (Cloud-only items, optional) | 1 for a Cloud-only folder; absent for a file (§4.4) |

A reader ignores entry fields it doesn't know unless the tree lists them as critical, and refuses an unknown kind.

**Example.** A tree holding one empty file `a`, mode 0644, all three times 1700000000.0, owner 501 and group 20, encodes as these 59 bytes:

```
a3 00 64 74726565 01 01 02 81
   aa 00 41 61  01 00  02 00  03 19 01a4
      04 82 1a 6553f100 00  05 82 1a 6553f100 00  06 82 1a 6553f100 00
      08 a1 00 19 01f5  09 a1 00 14  0a 80
```

**Totals.** A subdirectory entry carries the number of files, the number of directories and the logical bytes in its whole subtree, so a reader can show the size of a folder without reading every tree below it. Totals are for display only. A reader MUST NOT rely on them for anything else, such as restore progress accounting, without counting.

### 3.8 Snapshot manifests

A Snapshot manifest records:

- the Snapshot ID (random) and its time;
- the **writer Snapshot number**: 1 for a writer key's first Snapshot, then one higher for each Snapshot that key signs (§3.3);
- the Writer registry version the writer held when it signed;
- the backed-up roots, for example each home folder and each policy-added server path: each root's path, tree reference and totals (§3.7), so the totals give the Snapshot's counts for display, and the permissions of the folders that lead to it;
- the backup source's identifier;
- the Key epoch it was sealed in.

The manifest is a COSE_Sign1 object of kind `"manifest"` signed by the writer (§2.7), whose key ID is in its protected header. Its payload is a map, object version 1:

| Key | Field | Value |
|---|---|---|
| 0 | type tag | text, `"manifest"` |
| 1 | object version | 1 |
| 2 | Snapshot ID | 16 bytes |
| 3 | time | `[seconds, nanoseconds]` |
| 4 | writer Snapshot number | unsigned, from 1 |
| 5 | Writer registry version | unsigned |
| 6 | roots | array of maps: 0 path (bytes), 1 tree reference, 2 totals (as in trees), 3 folders (optional, below) |
| 7 | backup source ID | bytes |
| 8 | Key epoch | unsigned |
| 9 | partial (optional) | 1: a partial Snapshot, below |
| 10 | critical (optional) | array of the manifest field keys a reader must understand (§1.2) |

A reader looks the key ID up in the Writer registry, verifies the signature with that key, and only then decodes the payload and checks the validity window and the revocation count (§3.3). It also checks that the manifest is the one its object's name says (§3.9), and that it says it was sealed in the Key epoch its sealed header names.

**A root's folders.** A tree records the permissions of everything inside a root, but not of the root folder itself or the folders above it, which decide who could reach it. A root's field 3, when present, records them: an array of maps, one for each folder from `/` down to the root itself, along the root's path with symbolic links resolved, each with 0 mode, 1 owner and 2 group (as in trees, §3.7), and 3 attributes (optional, a map from attribute name to its value, always inline, as in trees; for example `macos.acl`). A reader that decides what a person could have read at a Snapshot uses them; without them, as in Snapshots written before they existed, it has nothing recorded to go on for those folders. The field is not critical: a reader that doesn't know it restores correctly without it.

A manifest is the only signed object in a Snapshot. Because every tree and chunk is identified by a keyed hash of its plaintext, and every reference is verified on read, one signature authenticates the whole tree (ADR 0008).

Manifests are identical on every Destination that holds the Snapshot (ADR 0009).

**Partial Snapshots.** A long backup MAY write partial Snapshots as it goes, as checkpoints (ADR 0014). A partial Snapshot holds every item the backup had finished when it was written. An item it hadn't reached keeps its previous Snapshot's entry, or is absent if it has none, so an absent item may not have been deleted. Its manifest has field 9 set to 1 and lists 9 in field 10, which makes it critical: a reader that doesn't know partial Snapshots refuses one. A complete Snapshot's manifest has neither field. A partial Snapshot has the same time as the backup's complete Snapshot, and its writer Snapshot number is lower, so of two Snapshots with the same time, the higher number is the later.

### 3.9 Naming within a Destination

On a cloud Destination, each Organization has its own bucket, and each backup source its own **prefix** in it: the backup source's 16-byte ID as 32 lowercase hex digits. A prefix may sit inside a folder of the bucket. On a drive, a Repository is kept at `<drive>/FileCellar/<prefix>/`; an export to a drive puts each Repository at `<the folder chosen>/<prefix>/`, beside a note. Within a prefix, objects are named exactly so:

```
writers/<registry version, 20 decimal digits>.reg                 Writer registry versions (§3.3)
keys/epoch-<Key epoch, 10 decimal digits>.rec                     Key epoch records (§2.6)
keys/<…>.wrap                                                     Key wrappings to FileCellar's own keys (§2.8): a reader ignores them
snapshots/<yyyyMMdd'T'HHmmss'Z'>-<Snapshot ID, 32 hex>.snap       Snapshot manifests (§3.8)
index/<writer key ID, 64 hex>-<sequence, 20 decimal digits>.seg   chunk index segments (§3.6)
packs/<first 2 hex of the pack ID>/<pack ID, 32 hex>.pack         packs (§3.4)
```

Numbers are zero-padded decimal; hex is lowercase. A Snapshot's name holds its time in UTC to the second, and its ID: a reader checks both against the manifest it holds (§3.8). A Repository may hold other folders, written for FileCellar's own use; a reader ignores any folder or name it doesn't know. On a drive, a file whose name starts with `.` is a writer's temporary file, linked into place under its real name only once whole; a reader ignores it.

Object names contain only random IDs, sequence numbers, Key epochs, key IDs and Snapshot times. They MUST NOT contain chunk IDs, file names or paths.

### 3.10 Encoding

Trees, Snapshot manifests, the Writer registry, Key epoch records, index segments and kits are encoded in **deterministic CBOR**: RFC 8949's core deterministic encoding requirements (§4.2.1). Integers and lengths take their shortest form, indefinite lengths are not allowed, and map keys are sorted by their encoded bytes. Fields are keyed by small integers, assigned per object type in this document. A reader MUST reject an encoding that isn't deterministic, because two encodings of one tree would give two different tree references (ADR 0012).

Critical fields (§1.2) are flagged by a per-object list of the critical field keys it uses: a manifest's field 10 (§3.8) and a tree's field 3 (§3.7), which lists entry fields. A reader that finds an unknown key on that list refuses the object.

Every object's fields are numbered in this document: Key epoch records in §2.6, kits in §2.8, the Writer registry in §3.3, index segments in §3.6, trees in §3.7 and manifests in §3.8.

## 4. Nodes and metadata

### 4.1 Portable core

Every node has these core fields:

- type: file, directory, symlink, or Cloud-only item (§4.4). Other kinds are reserved (§3.7): sockets, FIFOs, device nodes and other special files aren't recorded;
- name (bytes as stored by the filesystem; how names that differ only in Unicode normalization are recorded is open, §8);
- size;
- mode (POSIX permission bits);
- times: modification and change, birth time when the platform provides it, and optionally access time. FileCellar's agent doesn't record access time: reading a file to back it up, or listing a folder, changes it, so recording it would rewrite every tree on every backup. A reader leaves access time alone when none is recorded;
- owner and group, each recorded three ways: numeric ID, account name, and the directory-services UUID when the platform has one.

The three-way identity is required. macOS ACL entries name people by UUID, so without UUIDs a restore to another Mac cannot remap ACLs onto its accounts, and a reader cannot evaluate what a local user could have opened at that Snapshot.

### 4.2 Namespaced attributes

Everything beyond the core is stored as namespaced attributes, each in its platform's own native format:

| Namespace | Examples |
| --- | --- |
| `macos.*` | `macos.acl`, `macos.finderinfo`, `macos.flags` (BSD file flags), `macos.resourcefork` |
| `xattr.*` | Extended attributes by their own name |

`linux.*` is reserved for Linux's own forms, such as POSIX ACLs; nothing is recorded under it yet.

A reader restores the attributes the target platform supports and reports the rest ("14 attributes can't be restored on Linux"). An attribute namespace MAY be marked critical (§1.2) only if restoring without it would be wrong rather than incomplete.

Large attribute values (for example, resource forks) are stored as chunks and referenced by chunk ID, like file content.

The `macos.*` attributes have fixed forms:
- **`macos.finderinfo` and `macos.resourcefork`** hold the values of `com.apple.FinderInfo` and `com.apple.ResourceFork`.
- **`macos.flags`** holds the BSD file flags as a 4-byte big-endian value. A reader doesn't set `UF_COMPRESSED`, because restored content isn't compressed, and sets the flags last, since some flags lock the item against further changes.
- **`macos.acl`** holds the ACL in the external form `acl_copy_ext_native` produces.

Whether a value is stored inline or as chunks is the writer's choice.

Two macOS attributes are recorded as `xattr.*` but MUST NOT be written back: `com.apple.macl`, which macOS's privacy protection manages, and `com.apple.decmpfs`, which belongs to filesystem compression. A reader reports them like any other attribute it can't restore.

### 4.3 Hardlinks and sparse files

- **Hardlinks** are recorded as hardlink groups within a Snapshot (field 15, §3.7). Each member entry carries the group ID and the file's content; a reader restores the first member it writes and links the others to it.
- **Sparse files.** A file's holes are stored as chunks of zeros of the maximum chunk size (§2.3), so every hole costs one stored chunk, however long. There is no separate sparse map. A reader that recognizes that chunk's ID MAY leave a hole where it falls rather than write zeros; the file's bytes are the same either way.

### 4.4 Cloud-only items

A Cloud-only item is a node for a file or folder that was a cloud placeholder on the Mac when the Snapshot was taken (kind 3, §3.7). It records the core fields and, where known, the provider (field 16): the sync service whose placeholder it was. A folder's placeholder, one whose listing the sync service hadn't downloaded, has field 17 set to 1; nothing in it is recorded. A Cloud-only item has no content chunks and cannot be restored from the Repository: a reader lists it and says why it isn't restored. Its size is the placeholder's, which is the file's real size. Its folder's totals (field 12) count it as a file but not its bytes, since they aren't in the Snapshot; a Cloud-only folder counts as one folder.

## 5. What a reader can rely on

- **A Snapshot exists once its manifest does.** A writer writes a Snapshot's packs, then its index segments, then its manifest, last. Packs and segments that no manifest needs are leftovers of an interrupted backup, and a reader ignores them.
- **Packs are per Destination** (ADR 0009). The same chunk may live in different packs on different Destinations, and each Destination has its own index. Only Snapshot manifests and the chunks themselves (identified by chunk ID) are the same everywhere.
- **Snapshots are thinned.** A Destination keeps the Snapshots its Retention keeps; the others' manifests are deleted, and later their packs. A reader reads what is there.
- **A Snapshot may be kept for a path alone.** A Legal hold on a path (ADR 0064) can keep a Snapshot's manifest with only what a reader needs to read that path: the trees from its root down to the path, everything under it, the packs and index segments that hold and locate those, and every Key epoch record and Writer registry version. A reader restores and verifies that path from such a Snapshot as from any other; what's outside it is missing, and a reader that checks the whole Snapshot reports it so.

## 8. Open items

- **Name normalization.** How names that differ only in Unicode normalization are recorded and restored across macOS and Linux.
