import { runEmailDiagnostics } from '../services/email/mailer.ts';

async function main() {
  const testRecipient = process.argv[2]?.includes('@') ? process.argv[2] : undefined;
  const report = await runEmailDiagnostics(
    testRecipient ? { sendTestTo: testRecipient } : undefined
  );
  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error('[CyberVault Email Diagnose] Error:', (err as Error).message);
  process.exit(1);
});
