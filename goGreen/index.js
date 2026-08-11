import fs from "fs/promises";
import moment from "moment";
import simpleGit from "simple-git";
import random from "random";
import { fileURLToPath } from "url";
import path from "path";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_FILE_PATH = path.join(__dirname, "data.json");

// Date range: June 1, 2026 → August 11, 2026 (today)
const START_DATE = moment("2026-06-01");
const END_DATE   = moment("2026-08-11");
const TOTAL_DAYS = END_DATE.diff(START_DATE, "days"); // 71 days

// Pick a random date strictly within Jun 1 – Aug 11 2026
const generateDateInRange = () => {
  const offsetDays = random.int(0, TOTAL_DAYS);
  return START_DATE.clone().add(offsetDays, "days").format();
};

const makeCommits = async (totalCommits) => {
  const git = simpleGit();

  try {
    for (let i = 0; i < totalCommits; i++) {
      const date = generateDateInRange();
      console.log(`[${i + 1}/${totalCommits}] Commit → ${date}`);

      await fs.writeFile(DATA_FILE_PATH, JSON.stringify({ date }));
      await git.add([DATA_FILE_PATH]);
      await git.commit(date, { "--date": date });
    }

    console.log("Pushing to main...");
    await git.push();
    console.log("✅ Done! 100 commits pushed to main for Jun–Aug 2026.");
  } catch (error) {
    console.error("Error:", error.message);
  }
};

makeCommits(100);
