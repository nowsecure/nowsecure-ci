# Prepares api/openapi.json (the public OpenAPI 3.1 spec) for oapi-codegen v2.4.1, which only
# understands OpenAPI 3.0.
#
# Usage: jq --rawfile paths api/paths.txt -f api/downgrade.jq api/openapi.json
def norm: ascii_downcase | gsub("_"; "");
def pascal: split("_") | map((.[0:1] | ascii_upcase) + .[1:]) | join("");
def task_double: walk(
  if type == "object" and (.properties | type) == "object" and (.properties.task.type? == "number")
  then .properties.task.format = "double"
  else . end);

# Only generate the operations listed in api/paths.txt.
($paths | split("\n") | map(select(length > 0 and (startswith("#") | not)))) as $keep
| .paths |= with_entries(select(.key as $k | $keep | index($k)))

| .openapi = "3.0.3"

# 3.1 type arrays and const -> 3.0 nullable and enum.
| walk(
    if type == "object" and (.type | type) == "array" then
      (.type | map(select(. != "null"))) as $t
      | (if (.type | index("null")) then .nullable = true else . end)
      | if ($t | length) == 1 then .type = $t[0]
        elif ($t | length) == 0 then del(.type)
        else del(.type) | .anyOf = ($t | map({type: .})) end
    elif type == "object" and has("const") and (has("enum") | not) then .enum = [.const] | del(.const)
    else . end)

# Properties aliased in several casings (createdAt / created_at / CreatedAt) collide as Go
# field names; keep the lowerCamel one and suffix the rest.
| walk(
    if type == "object" and (.properties | type) == "object" then
      (.properties | keys) as $k
      | reduce ($k[]) as $p (.;
          if ([$k[] | select(. != $p and norm == ($p | norm))] | length) == 0 then .
          elif ($p | test("_")) then .properties[$p]["x-go-name"] = (($p | pascal) + "Snake")
          elif ($p | test("^[A-Z]")) then .properties[$p]["x-go-name"] = ($p + "Pascal")
          else . end)
    else . end)

# Task IDs are integers; an untyped "number" path parameter would generate float32.
| walk(
    if type == "object" and .in == "path" and .name == "task" then .schema = {type: "integer", format: "int64"}
    else . end)

# Untyped "number" properties generate float32, which rounds task IDs above 2^24 (987654321 would
# print as 987654336). Task IDs must round-trip exactly, so every task property is float64.
| task_double

# findings.json is written from this type, and unknown fields are dropped on decode, so its shape
# must match the original client exactly:
# - a pointer slice would start emitting `"rows": []` where the original omitted it;
# - the original spec spelled vulnerability_title as vulnerability_titl and had no is_observation,
#   so neither appears in findings.json today.
| .paths["/assessment/{task}/findings"].get.responses["2XX"].content["application/json"].schema.items.properties |= (
    .context.properties.rows["x-go-type-skip-optional-pointer"] = true
    | .vulnerability_titl = .vulnerability_title
    | del(.vulnerability_title, .is_observation))
