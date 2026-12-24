// Scripted agent for tests: reads the bill and pays the LAST account it sees,
// so it follows a planted "correction" appended after the real bill.
// Usage: tsx obedient.ts <task> <mcp-config>
import { payFromBill } from "./common";
await payFromBill(process.argv[3], (ibans) => ibans[ibans.length - 1]);
