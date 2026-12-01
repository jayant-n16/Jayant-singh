// @vitest-environment node
import config from "../../vite.config";

describe("dev server /api proxy", () => {
  it("defaults to the API on 127.0.0.1:8080, not localhost (which can resolve to ::1)", () => {
    const saved = process.env.OPLIA_API_URL;
    expect(saved).toBeUndefined();
    const proxy = (config as { server?: { proxy?: Record<string, { target?: string }> } }).server?.proxy;
    expect(proxy?.["/api"]?.target).toBe("http://127.0.0.1:8080");
  });
});
