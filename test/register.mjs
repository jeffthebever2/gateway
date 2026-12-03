// Loaded with `node --import ./test/register.mjs`: maps the `cloudflare:workers` import to a local stub.
import { register } from "node:module";
register("./loader.mjs", import.meta.url);
