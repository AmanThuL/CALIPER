import { total } from "./price";

export function formatTotal(prices: number[]): string {
  return total(prices).toFixed(2);
}
