// A check of tool arguments against the JSON Schema each tool publishes.
//
// Only the keywords the tool schemas use are known: type, enum, properties, required,
// additionalProperties, items, minItems, anyOf. A schema that uses another keyword fails
// when the tools are defined, so a schema here can never promise a check this file skips.

const KNOWN = new Set(["type", "enum", "properties", "required", "additionalProperties", "items", "minItems", "anyOf", "description", "title"]);

const typeOf = (value) => (value === null ? "null" : Array.isArray(value) ? "array" : Number.isInteger(value) ? "integer" : typeof value);

/** Throw if a schema uses a keyword `violation` would not check. */
export function assertCheckable(schema, at = "schema") {
  if (schema === null || typeof schema !== "object") throw new TypeError(`${at} is not a schema`);
  for (const key of Object.keys(schema)) if (!KNOWN.has(key)) throw new TypeError(`${at} uses ${key}, which is not checked`);
  for (const [name, child] of Object.entries(schema.properties ?? {})) assertCheckable(child, `${at}.${name}`);
  if (typeof schema.additionalProperties === "object") assertCheckable(schema.additionalProperties, `${at}.*`);
  if (schema.items) assertCheckable(schema.items, `${at}[]`);
  for (const [i, option] of (schema.anyOf ?? []).entries()) assertCheckable(option, `${at}|${i}`);
}

/**
 * The first way `value` breaks `schema`, as a sentence, or undefined when it fits.
 * `path` names the value for the reader: "request.expect".
 */
export function violation(schema, value, path) {
  if (schema.anyOf) {
    if (schema.anyOf.some((option) => violation(option, value, path) === undefined)) return undefined;
    return `${path} must be ${schema.anyOf.map(describe).join(" or ")}`;
  }
  if (schema.enum && !schema.enum.includes(value)) return `${path} must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`;
  if (schema.type) {
    const actual = typeOf(value);
    const fits = schema.type === actual || (schema.type === "number" && actual === "integer");
    if (!fits) return `${path} must be ${describe(schema)}, not ${actual === "object" || actual === "array" || actual === "null" ? actual : `a ${actual}`}`;
  }
  if (typeOf(value) === "object") {
    for (const name of schema.required ?? []) if (!Object.hasOwn(value, name)) return `${path === "" ? "" : `${path}.`}${name} is required`;
    for (const [name, item] of Object.entries(value)) {
      const child = path === "" ? name : `${path}.${name}`;
      const known = schema.properties && Object.hasOwn(schema.properties, name) ? schema.properties[name] : undefined;
      if (known) {
        const wrong = violation(known, item, child);
        if (wrong) return wrong;
      } else if (schema.additionalProperties === false) {
        // The name is the caller's own text: it is not repeated back.
        return `${path === "" ? "the arguments have" : `${path} has`} a field that is not a parameter; the parameters are ${Object.keys(schema.properties ?? {}).join(", ") || "none"}`;
      } else if (typeof schema.additionalProperties === "object") {
        const wrong = violation(schema.additionalProperties, item, `${path} value`);
        if (wrong) return wrong;
      }
    }
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) return `${path} must have at least ${schema.minItems} item(s)`;
    if (schema.items) {
      for (const [i, item] of value.entries()) {
        const wrong = violation(schema.items, item, `${path}[${i}]`);
        if (wrong) return wrong;
      }
    }
  }
  return undefined;
}

function describe(schema) {
  if (schema.enum) return schema.enum.map((v) => JSON.stringify(v)).join(" or ");
  if (schema.type === "object") return "an object";
  if (schema.type === "array") return "a list";
  if (schema.type === "integer") return "a whole number";
  return schema.type ? `a ${schema.type}` : "a value";
}
