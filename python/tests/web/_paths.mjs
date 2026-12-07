import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
export const WEB = join(ROOT, "python", "src", "asclepius", "web");
export const webModule = (name) => import(pathToFileURL(join(WEB, name)).href);
