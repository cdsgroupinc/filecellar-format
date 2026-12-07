# FileCellar Repository Format and Reader

FileCellar backs up Macs and NAS devices into encrypted, signed **Repositories**. This repository publishes:

- **[The format specification](docs/format/spec.md)**: how a Repository is laid out, encrypted and signed, precise enough for an independent reader to list, verify and restore one from the document alone.
- **`FileCellarFormat`**: a Swift package that reads the format. FileCellar's own apps read and write Repositories with this same code, so it can't drift from what they write.
- **`filecellar-reader`**: a command-line tool that opens a Repository with a recovery kit or an export kit and its secret, then lists, verifies and restores it. It needs nothing from FileCellar: not its apps, its servers or its account.

The promise: an Organization's backups stay readable after it leaves FileCellar, and every reader release reads every earlier major version of the format, forever.

## Build

Swift 6 on macOS 15 or later, or Linux.

```
cd Packages/FileCellarReader
swift build -c release
.build/release/filecellar-reader --help
```

## Use

```
# Check the kit and list what it opens (the secret is asked for if not given with --secret or FILECELLAR_KIT_SECRET)
filecellar-reader open company.filecellarexport

# A source is a folder holding Repositories (a drive's FileCellar folder, or an Export to a Drive),
# or an S3-compatible bucket: s3://bucket/prefix, with credentials in AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY (and AWS_REGION, AWS_ENDPOINT_URL for non-AWS storage).
filecellar-reader snapshots <source> --kit company.filecellarexport
filecellar-reader ls <source> <snapshot> /Users/rosa/Documents --kit company.filecellarexport
filecellar-reader restore <source> <snapshot> /Users/rosa/Documents --to ./restored --kit company.filecellarexport
filecellar-reader verify <source> --kit company.filecellarexport
```

Every object is checked against its keyed ID and every Snapshot against its writer's signature. Anything the reader doesn't understand (a newer major version, an unknown critical field) is refused with exit code 3, never misread.

## License

Apache License 2.0. See [LICENSE](LICENSE).
