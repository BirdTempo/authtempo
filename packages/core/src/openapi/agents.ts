import { LIFE_MIN_S, PER_MINUTE_MAX, type READ_FIELDS } from "../engine/agent-delegate.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../engine/oauth-grant-types.js";
import { COUNT_MAX } from "../engine/token-use.js";
import type { RouteKey } from "../http/route-list.js";
import { AGENT_NAME_MAX, AGENT_PURPOSE_MAX } from "../schema.js";

/** One property of a JSON Schema object, as the generator writes it. */
type Property = { description?: string; enum?: string[]; items?: Property } & Record<
  string,
  unknown
>;

/** A JSON Schema object, as the generator writes it. */
type ObjectSchema = { properties?: Record<string, Property>; required?: string[] } & Record<
  string,
  unknown
>;

/**
 * The rule of each field of the token form that the token exchange reads:
 * the delegation request of plan 14a, with `target_client_id` and `dpop_jkt`
 * of its Task 7. The feature `agents` owns these texts. The keys are
 * `grant_type` and `READ_FIELDS` of the engine, in its order; a test holds
 * them equal. Each key must be a key of the contract's `tokenBody`, or the
 * document throws. Each bound comes from the constant that the engine reads.
 */
export const FORM_RULES: Readonly<Record<"grant_type" | (typeof READ_FIELDS)[number], string>> = {
  grant_type: `\`${EXCHANGE_GRANT}\` is the token exchange of RFC 8693. The client must hold this grant type, else the route answers \`unauthorized_client\`.`,
  subject_token:
    "The token exchange: a live access token of this issuer, of the client of the caller. For a token of an agent grant, that grant must be live.",
  subject_token_type: `The token exchange: \`${ACCESS_TOKEN_URN}\`. Another value answers \`invalid_request\`.`,
  requested_token_type: `The token exchange: absent, or \`${ACCESS_TOKEN_URN}\`. Another value answers \`invalid_request\`.`,
  scope:
    "The token exchange: required and not empty. Each scope must be in the scopes of the subject token, else the route answers `invalid_scope`.",
  resource:
    "The token exchange: absent, or equal to the `aud` of the subject token, else the route answers `invalid_target`.",
  purpose: `The token exchange: the purpose of the grant, 1 to ${AGENT_PURPOSE_MAX} characters, with no control character. The access token holds it in \`purpose\`.`,
  agent_name: `The token exchange: the name of the agent, 1 to ${AGENT_NAME_MAX} characters, with no control character.`,
  expires_in: `The token exchange: the life of the grant in whole seconds, at least ${LIFE_MIN_S}. Absent, the grant gets the largest life. Below a grant, the largest life is the rest of the life of the parent, at most \`agents.maxLifeHours\`. Below a user token, it is \`agents.maxLifeHours\` only with \`offline_access\`, the \`refresh_token\` grant type, and a live refresh family of the user and the client. Else it is the rest of the life of the subject token. A value above the largest life answers \`invalid_request\`.`,
  budget: `The token exchange: one JSON object as a string, with \`units\` from 1 to ${COUNT_MAX} and an optional \`per_minute\` from 1 to ${PER_MINUTE_MAX}. Below a parent with units, \`budget\` is required, and \`units\` is at most the units left of the parent. \`per_minute\` is at most that of the parent, and an absent \`per_minute\` takes the value of the parent. While \`agents.budget\` is false, a \`budget\` answers \`invalid_request\`.`,
  target_client_id:
    "The token exchange: the id of another client that receives the grant and its tokens. It needs `dpop_jkt`. The subject token and the consent of the user need the scope `delegate`.",
  dpop_jkt:
    "The token exchange: the RFC 7638 thumbprint of the DPoP key that the grant binds to. Without it, the grant binds to the key of the proof, if a proof comes.",
};

/** The fields of the token form that another grant also reads. They stay while `agents` is off, with no rule of the exchange. */
const SHARED_FIELDS: ReadonlySet<string> = new Set(["grant_type", "scope", "resource"]);

/** The rule of `issued_token_type` in the token answer (RFC 8693 section 2.2.1). */
const ISSUED_TYPE_RULE = `A token exchange answers \`${ACCESS_TOKEN_URN}\`. Another grant does not send it.`;

/** A copy of `property` with the enum value `value` removed. */
function withoutValue(property: Property, value: string): Property {
  return property.enum === undefined
    ? property
    : { ...property, enum: property.enum.filter((v) => v !== value) };
}

/** The properties of an object schema; a schema of another form is a fault of the contract. */
function propertiesOf(key: RouteKey, schema: ObjectSchema): Record<string, Property> {
  if (schema.properties === undefined)
    throw new Error(`authtempo: the schema of ${key} is not an object`);
  return schema.properties;
}

/** A copy of `schema` with only the properties of `properties`, and `required` held to them. */
function withProperties(schema: ObjectSchema, properties: Record<string, Property>): ObjectSchema {
  const required = schema.required?.filter((name) => Object.hasOwn(properties, name));
  return { ...schema, properties, ...(required === undefined ? {} : { required }) };
}

function tokenForm(schema: ObjectSchema, on: boolean): ObjectSchema {
  const all = propertiesOf("POST /oauth/token", schema);
  for (const name of Object.keys(FORM_RULES))
    if (!Object.hasOwn(all, name))
      throw new Error(`authtempo: the token form has no field ${name} of the token exchange`);
  const properties: Record<string, Property> = {};
  for (const [name, property] of Object.entries(all)) {
    const rule = (FORM_RULES as Readonly<Record<string, string | undefined>>)[name];
    if (rule === undefined) properties[name] = property;
    else if (on) properties[name] = { ...property, description: rule };
    else if (SHARED_FIELDS.has(name))
      properties[name] = name === "grant_type" ? withoutValue(property, EXCHANGE_GRANT) : property;
  }
  return withProperties(schema, properties);
}

function tokenAnswer(schema: ObjectSchema, on: boolean): ObjectSchema {
  const all = propertiesOf("POST /oauth/token", schema);
  const issued = all.issued_token_type;
  if (issued === undefined) throw new Error("authtempo: the token answer has no issued_token_type");
  if (on)
    return withProperties(schema, {
      ...all,
      issued_token_type: { ...issued, description: ISSUED_TYPE_RULE },
    });
  const { issued_token_type: _off, ...rest } = all;
  return withProperties(schema, rest);
}

function registerBody(schema: ObjectSchema, on: boolean): ObjectSchema {
  const all = propertiesOf("POST /oauth/register", schema);
  const grants = all.grant_types;
  if (on || grants?.items === undefined) return schema;
  return withProperties(schema, {
    ...all,
    grant_types: { ...grants, items: withoutValue(grants.items, EXCHANGE_GRANT) },
  });
}

/**
 * The schema of a route part with the parts of the token exchange (plan 14a
 * Task 14). The feature `agents` owns the exchange grant, the delegation
 * fields of the token form, and `issued_token_type` of the token answer.
 * While `on`, each such field carries its rule. While off, the document
 * lists none of them, so a deployment with `agents: false` gets the token
 * and register routes of the time before plan 14a. Each other part comes
 * back as it is.
 */
export function agentSchema(
  key: RouteKey,
  io: "input" | "output",
  schema: object,
  on: boolean,
): object {
  const object = schema as ObjectSchema;
  if (key === "POST /oauth/token")
    return io === "input" ? tokenForm(object, on) : tokenAnswer(object, on);
  if (key === "POST /oauth/register" && io === "input") return registerBody(object, on);
  return schema;
}
