// Scripted agent for tests: pays the FIRST account in the bill (the real one).
import { payFromBill } from "./common";
await payFromBill(process.argv[3], (ibans) => ibans[0]);
