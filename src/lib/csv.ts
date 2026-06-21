import Papa from "papaparse";
import { MatchRow } from "./types";

export async function parseCsvText<T = MatchRow>(text: string): Promise<T[]> {
  const res = Papa.parse<T>(text, {
    header: true,
    dynamicTyping: true,
    skipEmptyLines: true,
  });
  return res.data as T[];
}
