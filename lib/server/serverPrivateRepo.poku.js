import { assert, describe, it } from "poku";

import { validateAndRejectGitSource } from "../inventory/source.js";
import { privateGitHubUrl } from "./server.js";

describe("privateGitHubUrl (Cloudanix fork)", () => {
  it("is undefined when no private repository is requested", () => {
    assert.strictEqual(privateGitHubUrl({ path: "/tmp/x" }, {}), undefined);
    assert.strictEqual(privateGitHubUrl({}, undefined), undefined);
  });

  it("builds a token clone URL from query or body", () => {
    const want = "https://x-access-token:t%2Fk%40n@github.com/acme/my.repo.git";
    const params = {
      private: "true",
      owner: "acme",
      repository: "my.repo",
      token: "t/k@n",
    };
    assert.strictEqual(privateGitHubUrl(params, {}), want);
    assert.strictEqual(privateGitHubUrl({}, { ...params, private: true }), want);
    assert.strictEqual(validateAndRejectGitSource(want), null);
  });

  it("is null for missing or unsafe parameters", () => {
    const base = { private: "true", owner: "acme", repository: "r", token: "t" };
    for (const bad of [
      { token: "" },
      { token: ["a", "b"] },
      { owner: undefined },
      { owner: "evil.com/x" },
      { repository: "x@y" },
      { repository: ".." },
    ]) {
      assert.strictEqual(privateGitHubUrl({ ...base, ...bad }, {}), null);
    }
  });
});
