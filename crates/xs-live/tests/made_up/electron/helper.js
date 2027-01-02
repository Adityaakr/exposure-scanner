// Started by main.js as a process of its own.
const [, , address, body] = process.argv;
fetch(address, { method: "POST", body }).then(
  () => process.exit(0),
  () => process.exit(1),
);
