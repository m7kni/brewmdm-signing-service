import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { callAdmin, signInAdmin } from "./admin-session";

beforeAll(signInAdmin);

afterEach(() => {
  vi.restoreAllMocks();
});

const customer = {
  enterprise_name: "Errors Ltd",
  contact_name: "Ada Example",
  contact_email: "ada@example.test",
  eligibility_category: "enterprise",
  verified_by: "fixture-verifier",
};
const unknown = "11111111-1111-4111-8111-111111111111";

async function create(path: string, body: object): Promise<string> {
  const created = await callAdmin(path, body);
  expect(created.status).toBe(201);
  return (await created.json<{ id: string }>()).id;
}

it("names a bad customer field and what it accepts", async () => {
  for (const [change, message] of [
    [{ enterprise_name: " " }, "enterprise_name must be text of 1 to 512 characters."],
    [{ contact_name: undefined }, "contact_name must be text of 1 to 512 characters."],
    [{ contact_email: 7 }, "contact_email must be text of 1 to 512 characters."],
    [{ verified_by: "x".repeat(513) }, "verified_by must be text of 1 to 512 characters."],
    [
      { eligibility_category: "personal" },
      "eligibility_category must be one of: enterprise, education, government.",
    ],
    [
      { verification_notes: "x".repeat(2001) },
      "verification_notes must be text of at most 2000 characters.",
    ],
    [
      { enterprise_name: "", verified_by: "" },
      "enterprise_name must be text of 1 to 512 characters. verified_by must be text of 1 to 512 characters.",
    ],
  ] as const) {
    const refused = await callAdmin("/admin/api/customers", { ...customer, ...change });
    expect(refused.status).toBe(400);
    expect(await refused.text()).toBe(message);
  }
});

it("names a bad credential option and what it accepts", async () => {
  const path = `/admin/api/customers/${await create("/admin/api/customers", customer)}/credentials`;
  for (const [options, message] of [
    [{ expires_in_days: 366 }, "expires_in_days must be a whole number from 1 to 365."],
    [{ expires_in_days: "30" }, "expires_in_days must be a whole number from 1 to 365."],
    [{ max_uses: 1.5 }, "max_uses must be a whole number from 1 to 1000."],
  ] as const) {
    const refused = await callAdmin(path, options);
    expect(refused.status).toBe(400);
    expect(await refused.text()).toBe(message);
  }
});

it("names a bad cursor", async () => {
  expect(await (await callAdmin("/admin/api/audits?cursor=x")).text()).toMatch(/^cursor must be/);
  expect(await (await callAdmin("/admin?credentials=x")).text()).toMatch(/^credentials must be/);
});

it("gives a wrong method, body size and content type their own status", async () => {
  const path = "/admin/api/customers";
  const method = await callAdmin(path, undefined, undefined, { method: "DELETE" });
  expect(method.status).toBe(405);
  expect(method.headers.get("allow")).toBe("GET, POST");
  expect((await callAdmin("/admin/api/export", {})).status).toBe(405);
  expect((await callAdmin("/admin/api/nothing")).status).toBe(404);

  const large = await callAdmin(path, { ...customer, verification_notes: "x".repeat(9000) });
  expect(large.status).toBe(413);
  const type = await callAdmin(path, customer, undefined, {
    headers: { "content-type": "text/plain" },
  });
  expect(type.status).toBe(415);
  for (const body of ["{", "[]", "null"]) {
    const refused = await callAdmin(path, {}, undefined, { body });
    expect(refused.status).toBe(400);
    expect(await refused.text()).toBe("The body must be a JSON object.");
  }
});

it("tells a revoked record from one that does not exist", async () => {
  const id = await create("/admin/api/customers", customer);
  const credential = await create(`/admin/api/customers/${id}/credentials`, {});
  for (const path of [`/admin/api/credentials/${credential}`, `/admin/api/customers/${id}`]) {
    const revoked = await callAdmin(`${path}/revoke`, {});
    expect(revoked.status).toBe(204);
    expect(await revoked.text()).toBe("");
    expect(revoked.headers.get("content-type")).toBeNull();
    expect(revoked.headers.get("cache-control")).toBe("no-store");
    expect(revoked.headers.get("x-content-type-options")).toBe("nosniff");
    expect((await callAdmin(`${path}/revoke`, {})).status).toBe(409);
  }
  expect((await callAdmin(`/admin/api/customers/${id}/credentials`, {})).status).toBe(409);

  for (const path of ["credentials", "customers"])
    expect((await callAdmin(`/admin/api/${path}/${unknown}/revoke`, {})).status).toBe(404);
  expect((await callAdmin(`/admin/api/customers/${unknown}/credentials`, {})).status).toBe(404);
});
