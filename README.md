# CipherSight

CipherSight classifies a single HTTPS page visit using the direction, length,
relative timing, outer content type and flow membership of its TLS records.
Both training presets produce a student that predicts from these five features.

This release is based on the authors' original CipherSight research code,
including the implementation used for the camera-ready experiments. OpenAI
Codex, an AI coding assistant, helped reorganize and adapt that code for
public use, including the preprocessing, training, and prediction interfaces.

## Install

From this directory, install the Python package into a virtual environment. The
reference training environment used Python 3.10, PyTorch 2.4 and NumPy 1.26.

```sh
python -m pip install -e .
```

For direct PCAP input, install the .NET 10 SDK and the native capture library
(libpcap on Linux or macOS, Npcap on Windows). Build the offline reader once:

```sh
dotnet publish preprocessing/precise_decode/PreciseDecode.csproj -c Release -o .local/decoder
```

An editable installation finds this build automatically. For a different
location, pass `--decoder PATH/PreciseDecode.dll` or set `CIPHERSIGHT_DECODER`.
Training and prediction from Parquet require only the Python installation.

## Prepare a page visit

```sh
ciphersight prepare --pcap visit.pcap --output visit.parquet
```

Use one TLS-over-TCP page visit per capture, with the start of each TCP
connection included. The reader supports TLS 1.2 and TLS 1.3 over TCP.
QUIC/HTTP/3 captures and fragmented IPv6 traffic are outside its supported input.
The default `records` mode reads
encrypted traffic without a session key or site label. Each page is one Parquet
row with parallel lists:

| Column | Meaning |
|---|---|
| `rec_dir` | Direction relative to the client |
| `rec_len` | Observed TLS record length in bytes, including the five-byte header |
| `rec_dt` | Time since the previous record across the page, in seconds; zero for the first record |
| `rec_ctype` | Encoded outer TLS content type |
| `rec_flow_idx` | Flow index local to this page |

For training captures, supply a class identifier with `--site`. The reader
stores an opaque site ID. In `annotated` mode, a matching key log from your
own instrumented visit supplies the resource targets:

```sh
ciphersight prepare --mode annotated --pcap visit.pcap --keylog local.keys --site class-A --output train-pages/visit-a.parquet
```

Both modes use the same record sequence. The annotated representation adds
response spans, boundary labels and encoded resource attributes. If you already
have schema-v3 records, replace `--pcap visit.pcap` with `--jsonl records.jsonl`
and select the mode appropriate to those records.

The earlier representative export counted 12 plaintext HTTP passthrough entries
alongside 1,718 TLS records. The PCAP and JSONL readers keep the 1,718 TLS
records and 224 associated resources. Already-built Parquet is consumed as
provided. To apply this filtering to legacy data, regenerate it from its PCAP
or typed JSONL, where the original protocol is still available.

## Train

| Preset | Pretraining | LoRA fine-tuning |
|---|---|---|
| `p2_only` (paper model) | Masked record modeling (MRM) and resource-structure supervision (P1) | Page classification and privileged teacher distillation (P2); fine-tuning P1 is disabled |
| `tls_only` | MRM from a fresh initialization | Page classification with site labels |

```sh
ciphersight train --preset p2_only --data annotated-train-pages --output outputs/p2
ciphersight train --preset tls_only --data records-train-pages --output outputs/tls
```

Supply Parquet files containing training visits and a `site_id` per row, or
use `--split-manifest visits.csv` to select the training rows and map their
`sample_id` values to labels. The CSV columns are `sample_id,site_id,class_id,split`;
class IDs start at zero and training rows use `train`. Without a manifest,
the loader selects `split=train` when the column exists, otherwise it uses
the supplied files as the training split. Record-only inputs require no P1/P2
columns. Prepared Parquet from earlier releases is also accepted.

Both presets run pretraining followed by fine-tuning. Defaults are in
`configs/`; use `--seed` to select the seed or `--config overrides.yaml` to
override `model` and `train` settings. The paper used seeds 42–46, 20,000
optimizer steps per stage and an effective batch size of 96. For eight GPUs
on one node, prefix the training arguments with
`torchrun --standalone --nproc-per-node=8 -m ciphersight.train.cli`.
Use a new or empty output directory. It receives the merged student weights
(`student.pt`), architecture and input limit (`model_config.json`), and class
mapping (`labels.json`).

## Predict one visit

```sh
ciphersight predict --checkpoint outputs/p2 --pcap visit.pcap
ciphersight predict --checkpoint outputs/tls --records visit.parquet
```

Either checkpoint accepts either input. A Parquet prediction requires one row
and the five observable columns. The command returns a JSON object with
`class_id`, the corresponding `label` from the training map and its softmax
`confidence`. Use `--device cpu` or `--device cuda` to choose a device.

The original source code is licensed under Apache-2.0. See
[LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md).
