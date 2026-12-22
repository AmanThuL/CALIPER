import { withTax } from "./tax";

export function cartTotal(prices: number[]): number {
  return withTax(prices.reduce((sum, price) => sum + price, 0));
}

export function cartSize(prices: number[]): number {
  return prices.length;
}
