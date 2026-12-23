"""Three ordered, independently addressable storage targets."""
import hashlib
import os
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

NAMES = ("A", "B", "C")
URLS = os.environ.get("NODE_URLS", "http://127.0.0.1:9101,http://127.0.0.1:9102,http://127.0.0.1:9103").split(",")
BUCKET = "sentinel-vault"


@lru_cache
def s3(i):
    import boto3
    from botocore.config import Config
    return boto3.client("s3", endpoint_url=URLS[i], region_name="us-east-1",
                        aws_access_key_id=os.environ["MINIO_ROOT_USER"],
                        aws_secret_access_key=os.environ["MINIO_ROOT_PASSWORD"],
                        config=Config(signature_version="s3v4", connect_timeout=1, read_timeout=3,
                                      retries={"total_max_attempts": 2}, s3={"addressing_style": "path"}))


def request(i, method, key, data=None):
    if os.environ.get("STORAGE_DRIVER") == "s3":
        client = s3(i)
        if key == "health":
            client.list_buckets()
        elif method == "PUT":
            from botocore.exceptions import ClientError
            try:
                client.head_bucket(Bucket=BUCKET)
            except ClientError as e:
                if e.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
                try:
                    client.create_bucket(Bucket=BUCKET)
                except ClientError as race:
                    if race.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
                        raise
            client.put_object(Bucket=BUCKET, Key=key, Body=data)
        elif method == "GET":
            with client.get_object(Bucket=BUCKET, Key=key)["Body"] as body:
                return body.read()
        else:
            client.delete_object(Bucket=BUCKET, Key=key)
        return b""
    req = urllib.request.Request(URLS[i] + "/" + key, method=method, data=data,
                                 headers={"X-Node-Token": os.environ["NODE_TOKEN"]})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2) as resp:
        return resp.read()


def try_request(i, method, key, data=None):
    try:
        return request(i, method, key, data)
    except Exception:
        # Endpoint and object failures are isolated to the affected replica.
        return None


def all_nodes(method, key, data=None):
    with ThreadPoolExecutor(max_workers=3) as pool:
        return list(pool.map(lambda i: try_request(i, method, key, data), range(3)))


def fetch(key, digest):
    skipped = []
    for i, name in enumerate(NAMES):
        data = try_request(i, "GET", key)
        if data is None:
            skipped.append(name + " unavailable")
        elif hashlib.sha256(data).hexdigest() != digest:
            skipped.append(name + " integrity error")
        else:
            return data, name, skipped
    return None, None, skipped
