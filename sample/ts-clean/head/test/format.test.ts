import { expect, test } from "vitest";
import { formatTotal } from "../src/format";

test("formatTotal", () => {
  expect(formatTotal([1])).toBe("1.00");
});
