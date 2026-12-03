/**
 * authtempo schema version 20 for Postgres: the client label of a session
 * (plan 16a). Append-only: never edit a shipped migration. ta_session gets
 * client. It holds the label of handoff.clients whose redirect received the
 * handoff code. It tells which redirect received the code, not which program
 * holds the session. Only the handoff redeem sets it, once, at the creation
 * of the session. A hook cannot set it. Every other session holds null.
 * The column is nullable with no default and no fill, so a row of version 19
 * reads null. The statement changes no row. The columns keep the field order
 * of the schema.
 */
export const name = "0020_schema_v20";
export const sql = `
ALTER TABLE ta_session ADD COLUMN client text;

UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';
`;
