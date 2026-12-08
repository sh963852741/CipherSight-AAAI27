"""Public page feature columns and the category codes used by the trained model."""

import pyarrow as pa

RECORDS = {
    "rec_dir": pa.int8(), "rec_len": pa.int32(), "rec_dt": pa.float32(),
    "rec_ctype": pa.int8(), "rec_flow_idx": pa.int16(),
}
STRUCTURE = {
    "rec_resource_id": pa.int32(), "rec_boundary": pa.int8(), "rec_inner_ctype": pa.int8(),
}
RESOURCES = {
    "res_method": pa.int8(), "res_status": pa.int16(), "res_mime": pa.int8(),
    "res_enc": pa.int8(), "res_len_canonical": pa.int32(), "res_record_span": pa.list_(pa.int32()),
}

def feature_names(privileged):
    return list(RECORDS) + (list(STRUCTURE) + list(RESOURCES) if privileged else [])

def page_schema(privileged, metadata_columns):
    types = RECORDS | STRUCTURE | RESOURCES
    features = [(key, pa.list_(types[key])) for key in feature_names(privileged)]
    ids = [(key, pa.string()) for key in metadata_columns]
    return pa.schema(ids + features).with_metadata({b"ciphersight_schema": b"page_wf_v1"})

MIME_HTML, MIME_CSS, MIME_JS, MIME_JSON = 0, 1, 2, 3
MIME_IMG, MIME_FONT, MIME_VIDEO, MIME_AUDIO = 4, 5, 6, 7
MIME_OCTET, MIME_UNKNOWN = 8, 9
MIME_NUM_CLASSES = 10


def mime_to_code(content_type: str | None) -> int:
    """把 HTTP Content-Type 归到 10 个 MIME 大类。空/未知 → UNKNOWN(9)。"""
    if not content_type:
        return MIME_UNKNOWN
    ct = content_type.split(";", 1)[0].strip().lower()
    if ct in ("text/html", "application/xhtml+xml"):
        return MIME_HTML
    if ct == "text/css":
        return MIME_CSS
    if ct in ("application/javascript", "text/javascript", "application/x-javascript"):
        return MIME_JS
    if ct == "application/json" or ct.endswith("+json"):
        return MIME_JSON
    if ct.startswith("image/"):
        return MIME_IMG
    if ct.startswith("font/") or ct in ("application/font-woff", "application/font-woff2",
                                        "application/vnd.ms-fontobject", "application/x-font-ttf"):
        return MIME_FONT
    if ct.startswith("video/"):
        return MIME_VIDEO
    if ct.startswith("audio/"):
        return MIME_AUDIO
    if ct == "application/octet-stream":
        return MIME_OCTET
    return MIME_UNKNOWN


def encoding_to_code(enc: str | None) -> int:
    """identity=0, gzip=1, br=2, deflate=3, other=4。"""
    if not enc:
        return 0
    e = enc.strip().lower()
    return {"identity": 0, "gzip": 1, "br": 2, "deflate": 3}.get(e, 4)


def method_to_code(method: str | None) -> int:
    """GET=0, POST=1, 其他=2, NONE=3。"""
    if not method:
        return 3
    m = method.strip().upper()
    return {"GET": 0, "POST": 1}.get(m, 2)


def outer_ctype_to_code(content_type: str | None) -> int:
    """外层 TLS content_type：Handshake=0, ApplicationData=1, Alert=2, ChangeCipherSpec=3, Other=4。"""
    if not content_type:
        return 4
    c = content_type.strip().lower()
    return {
        "handshake": 0,
        "applicationdata": 1, "application_data": 1,
        "alert": 2,
        "changecipherspec": 3, "change_cipher_spec": 3,
    }.get(c, 4)


