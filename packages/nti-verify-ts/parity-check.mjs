import { parseStrict } from "./src/json-strict.ts";
import { canonicalText } from "./src/canonical.ts";
const cases = process.argv.slice(2);
for (const c of cases) {
  try {
    process.stdout.write(canonicalText(parseStrict(c)) + "\n");
  } catch (error) {
    process.stdout.write(`ERR ${error.name}: ${error.message}\n`);
  }
}
