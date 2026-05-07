import { createClient } from "@supabase/supabase-js";
import * as dotenv from "dotenv";
dotenv.config();

const supabase = createClient(
  process.env.SUPABASE_URL!,
  process.env.SUPABASE_KEY!
);

async function test() {
  console.log("URL:", process.env.SUPABASE_URL);
  console.log("KEY prefix:", process.env.SUPABASE_KEY?.substring(0, 20));

  // Test 1: ดึงทุก row
  const { data: all, error: e1 } = await supabase
    .from("members")
    .select("*");
  console.log("All members:", JSON.stringify(all));
  console.log("Error:", JSON.stringify(e1));

  // Test 2: query ด้วย UID
  const { data: found, error: e2 } = await supabase
    .from("members")
    .select("*")
    .eq("rfid_uid", "81:8A:72:9A");
  console.log("Found by UID:", JSON.stringify(found));
  console.log("Error:", JSON.stringify(e2));
}

test();