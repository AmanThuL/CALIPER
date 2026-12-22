import { expect, test } from "vitest";
import { total } from "../src/price";

test("total", () => {
  expect(total([1, 2])).toBe(3);
  expect(total([])).toBe(0);
});
