from ds_store import DSStore

with DSStore.open('DS_Store', 'r') as store:
    for entry in store:
        if hasattr(entry, 'filename'):
            print(f"{entry.filename}")