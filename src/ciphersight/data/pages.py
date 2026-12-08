"""Index Parquet pages by row group and project only the requested feature columns."""

import csv
import glob
from pathlib import Path

import pyarrow.parquet as pq
from torch.utils.data import Dataset

from dataset_builder.schema import RECORDS, RESOURCES, STRUCTURE, feature_names


def _read_manifest(path, split):
    with open(path, newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        required = {"sample_id", "site_id", "class_id"}
        if split is not None:
            required.add("split")
        if required - set(reader.fieldnames or []):
            raise ValueError(f"split manifest requires {sorted(required)}")
        visits = {}
        labels = {}
        for row in reader:
            site, sample, label = row["site_id"], row["sample_id"], int(row["class_id"])
            if not site or not sample or label < 0:
                raise ValueError("invalid sample, site or class in split manifest")
            if labels.setdefault(site, label) != label:
                raise ValueError("site has conflicting class IDs in split manifest")
            if split is None or row["split"] == split:
                if sample in visits:
                    raise ValueError("duplicate selected sample ID in split manifest")
                visits[sample] = site
        if not visits:
            raise ValueError("split manifest selected no visits")
        if len(set(labels.values())) != len(labels):
            raise ValueError("distinct sites share a class ID in split manifest")
        return visits, labels


class PageDataset(Dataset):
    """A sequence of page dictionaries. A user-supplied class map is kept intact."""

    def __init__(self, path, *, privileged, label_map, max_records, split, split_manifest, read_metadata):
        if max_records < 1:
            raise ValueError("max_records must be positive")
        if not read_metadata and any(x is not None for x in (label_map, split, split_manifest)):
            raise ValueError("labels and splits require read_metadata=True")
        path = Path(path)
        if path.is_file():
            self.paths = [path]
        elif path.is_dir():
            self.paths = sorted(path.rglob("*.parquet"))
        else:
            self.paths = sorted(Path(p) for p in glob.glob(str(path), recursive=True))
        if not self.paths:
            raise FileNotFoundError(f"no Parquet inputs matched {path}")
        self.privileged = privileged
        self.columns = feature_names(privileged)
        self.max_records = max_records
        visits = None
        if split_manifest is not None:
            visits, classes = _read_manifest(split_manifest, split)
            if label_map is not None and any(label_map.get(s) != c for s, c in classes.items()):
                raise ValueError("label map disagrees with split manifest")
            label_map = classes if label_map is None else label_map
        self.index = []
        found = set()
        sites = set()
        for file_index, path in enumerate(self.paths):
            parquet = pq.ParquetFile(path)
            names = set(parquet.schema_arrow.names)
            missing = set(self.columns) - names
            if missing:
                raise ValueError(f"{path.name} missing required {'annotated' if privileged else 'records'} columns: {sorted(missing)}")
            if visits is not None and "sample_id" not in names:
                raise ValueError("split manifest requires sample_id in Parquet")
            ids = sorted(names & {"sample_id", "site_id", "split"}) if read_metadata else []
            for group in range(parquet.num_row_groups):
                metadata = parquet.read_row_group(group, columns=ids).to_pydict() if ids else {}
                for i in range(parquet.metadata.row_group(group).num_rows):
                    sample = metadata["sample_id"][i] if "sample_id" in metadata else None
                    site = metadata["site_id"][i] if "site_id" in metadata else None
                    fold = metadata["split"][i] if "split" in metadata else None
                    if visits is not None:
                        if sample not in visits:
                            continue
                        if site is not None and site != visits[sample]:
                            raise ValueError("Parquet and manifest disagree about a sample's site")
                        if sample in found or (split is not None and fold is not None and fold != split):
                            raise ValueError("ambiguous or inconsistent split membership")
                        found.add(sample)
                        site = visits[sample]
                    elif split is not None and "split" in metadata and fold != split:
                        continue
                    self.index.append((file_index, group, i, sample, site))
                    if site is not None:
                        sites.add(site)
        if visits is not None and len(found) != len(visits):
            raise ValueError(f"Parquet is missing {len(visits) - len(found)} selected manifest visits")
        if not self.index:
            raise ValueError("no pages in requested dataset or split")
        self.label_map = dict(label_map) if label_map is not None else {s: i for i, s in enumerate(sorted(sites))}
        self._cached_group = None
        self._table = None

    def __len__(self):
        return len(self.index)

    def __getitem__(self, index):
        fi, group, local, sample, site = self.index[index]
        if self._cached_group != (fi, group):
            self._table = pq.ParquetFile(self.paths[fi]).read_row_group(group, columns=self.columns)
            self._cached_group = fi, group
        page = {k: self._table[k][local].as_py() for k in self.columns}
        length = len(page["rec_dir"])
        record_columns = list(RECORDS) + (list(STRUCTURE) if self.privileged else [])
        if length == 0 or any(len(page[k]) != length for k in record_columns):
            raise ValueError("record columns have inconsistent or zero lengths")
        if self.privileged:
            count = len(page["res_mime"])
            if any(len(page[k]) != count for k in RESOURCES):
                raise ValueError("resource columns have inconsistent lengths")
            if any(p < 0 or p >= length for span in page["res_record_span"] for p in span):
                raise ValueError("resource span outside its page")
        if length > self.max_records:
            for k in record_columns:
                page[k] = page[k][:self.max_records]
            if self.privileged:
                page["res_record_span"] = [[i for i in span if i < self.max_records] for span in page["res_record_span"]]
        page.update(sample_id=sample, site_id=site, label=self.label_map.get(site, -1))
        return page


def load_pages(path, *, privileged=False, label_map=None, max_records=1024, split=None, split_manifest=None,
               read_metadata=True):
    """Load one file, a directory or a glob. Without a split field/manifest, the input is preselected."""
    return PageDataset(path, privileged=privileged, label_map=label_map, max_records=max_records,
                       split=split, split_manifest=split_manifest, read_metadata=read_metadata)
