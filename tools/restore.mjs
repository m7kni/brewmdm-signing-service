import { open, readFile, unlink } from "node:fs/promises";
import { restoreSql } from "./restore-snapshot.ts";

try {
  const [input, checksum, output] = process.argv.slice(2);
  const bytes = await readFile(input);
  const sql = await restoreSql(
    bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
    checksum,
  );
  const file = await open(output, "wx", 0o600);
  try {
    await file.writeFile(sql);
  } catch (error) {
    await unlink(output);
    throw error;
  } finally {
    await file.close();
  }
} catch {
  // JSON parse errors may include raw snapshot contents.
  console.error("Restore failed. Check the snapshot, metadata checksum and unused output path.");
  process.exitCode = 1;
}
