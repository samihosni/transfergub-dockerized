#!/usr/bin/env python3
import os, sys, datetime, pymongo

MONGO_URL = os.getenv("MONGO_URL", "mongodb://mongoadmin:root@10.72.195.200:27017/lustre_metadata?authSource=admin")
AD_DOMAIN = os.getenv("AD_DOMAIN", "int.oden2.com")
BASE_PATH = os.getenv("LUSTRE_BASE", "/mnt/remote_tmp")
USERS     = os.getenv("FEX_USERS", "elhosni,bouchmel,3puser").split(",")

def seed_user(collection, username):
    upn      = f"{username}@{AD_DOMAIN}"
    user_dir = os.path.join(BASE_PATH, f"{username}_dir")

    if not os.path.exists(user_dir):
        print(f"  [SKIP] Not found: {user_dir}")
        return

    # Get all current Lustre paths for this user
    lustre_paths = set()
    count = 0

    for root, dirs, files in os.walk(user_dir):
        # Index the directory itself (except the root user_dir)
        if root != user_dir:
            rel = os.path.relpath(root, user_dir)
            stat = os.stat(root)
            doc = {
                "owner":     upn,
                "user":      upn,
                "filename":  os.path.basename(root),
                "file_path": root,
                "size":      0,
                "mtime":     datetime.datetime.utcfromtimestamp(stat.st_mtime),
                "type":      "directory",
            }
            collection.update_one(
                {"owner": upn, "file_path": root},
                {"$set": doc},
                upsert=True
            )
            lustre_paths.add(root)
            count += 1
            print(f"  [DIR]  {root}")

        # Index all files
        for fname in files:
            fpath = os.path.join(root, fname)
            stat  = os.stat(fpath)
            doc   = {
                "owner":     upn,
                "user":      upn,
                "filename":  fname,
                "file_path": fpath,
                "size":      stat.st_size,
                "mtime":     datetime.datetime.utcfromtimestamp(stat.st_mtime),
                "type":      "file",
            }
            collection.update_one(
                {"owner": upn, "file_path": fpath},
                {"$set": doc},
                upsert=True
            )
            lustre_paths.add(fpath)
            count += 1
            print(f"  [FILE] {fpath}")

    # Remove MongoDB entries for paths that no longer exist on Lustre
    existing = collection.find({"owner": upn}, {"file_path": 1, "_id": 1})
    removed = 0
    for doc in existing:
        if doc["file_path"] not in lustre_paths:
            collection.delete_one({"_id": doc["_id"]})
            print(f"  [DEL]  {doc['file_path']} (no longer on Lustre)")
            removed += 1

    print(f"  => {count} entries synced, {removed} removed for {upn}\n")

client     = pymongo.MongoClient(MONGO_URL)
collection = client["lustre_metadata"]["files"]

users = sys.argv[1:] if len(sys.argv) > 1 else USERS

for username in users:
    print(f"Seeding: {username}")
    seed_user(collection, username)

print("Done.")
client.close()
