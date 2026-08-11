import fs from "fs/promises";
import moment from "moment";
import simpleGit from "simple-git";
import random from "random";

const DATA_FILE_PATH = "./data.json";
const WEEKS_IN_YEAR = 54;
const DAYS_IN_WEEK = 6;

// Abstracted responsibility: Date generation
const generateRandomPastDate = () => {
  const randomWeekOffset = random.int(0, WEEKS_IN_YEAR);
  const randomDayOffset = random.int(0, DAYS_IN_WEEK);

  return moment()
    .subtract(1, "y")
    .add(1, "d")
    .add(randomWeekOffset, "w")
    .add(randomDayOffset, "d")
    .format();
};

// Modern Async/Await with simple loop and error handling
const makeCommits = async (totalCommits) => {
  const git = simpleGit();

  try {
    for (let i = 0; i < totalCommits; i++) {
      const date = generateRandomPastDate();
      console.log(`Creating commit for: ${date}`);

      const data = { date };
      await fs.writeFile(DATA_FILE_PATH, JSON.stringify(data));
      await git.add([DATA_FILE_PATH]);
      await git.commit(date, { "--date": date });
    }

    console.log("Pushing all commits to remote...");
    await git.push();
    console.log("Done!");
  } catch (error) {
    console.error("An error occurred during the commit process:", error.message);
  }
};

makeCommits(100);
