import { cartSize } from "./cart";

export function withTax(amount: number): number {
  return amount * 1.2;
}

export function taxPerItem(prices: number[]): number {
  return withTax(1) / cartSize(prices);
}
