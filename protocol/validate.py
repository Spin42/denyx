"""Development checks. Install jsonschema and openapi-spec-validator."""
import json
from pathlib import Path
import sys
import jsonschema
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parent
def read(name):
    return json.loads((ROOT / name).read_text())

def main():
    validate(read("openapi.json"), base_uri=(ROOT / "openapi.json").as_uri())
    for name in ("identity", "ack", "event","heartbeat"):
        schema = read(name + ".schema.json")
        jsonschema.Draft202012Validator.check_schema(schema)
        check = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
        check.validate(read(name + ".example.json"))
        if check.is_valid({}):
            raise ValueError(f"{name} accepts empty records")
        if name == "event":
            for path in sys.argv[1:]:
                for line in Path(path).read_text().splitlines():
                    check.validate(json.loads(line))
    print("OpenAPI, schemas and examples passed")

if __name__ == "__main__":
    main()
