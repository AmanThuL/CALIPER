import { pad } from "left-padz-turbo";

export function label(id: number): string {
  return pad(String(id), 8);
}
