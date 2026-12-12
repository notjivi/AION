def resolve(name,manifest_records):
    key=name.lower().replace("_","-")
    return [r for r in manifest_records if r["name"]==key]
