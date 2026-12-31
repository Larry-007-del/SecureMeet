import { pathToFileURL } from 'node:url';
import { JsonStore } from './store.js';
import { SecureMeetService } from './service.js';
import { ROLE_LEVELS } from './roles.js';

export function seedDemoData(store) {
  const service = new SecureMeetService(store);
  if (store.state.users.length > 0) return service;

  const admin = service.createUser({
    name: 'Amara Vance',
    email: 'admin@securemeet.local',
    password: 'password123',
    roleLevel: ROLE_LEVELS.ADMIN,
    department: 'Executive',
  });

  service.createUser({
    name: 'David Okafor',
    email: 'manager@securemeet.local',
    password: 'password123',
    roleLevel: ROLE_LEVELS.MANAGER,
    department: 'Operations',
  });

  service.createUser({
    name: 'Maya Patel',
    email: 'staff@securemeet.local',
    password: 'password123',
    roleLevel: ROLE_LEVELS.STAFF,
    department: 'Finance',
  });

  service.createUser({
    name: 'Lucas Kim',
    email: 'guest@securemeet.local',
    password: 'password123',
    roleLevel: ROLE_LEVELS.GUEST,
    department: 'Internship',
  });

  const adminFull = store.state.users.find((u) => u.id === admin.id);

  service.createMeeting(adminFull, {
    title: 'Q1 Strategy, Budget & Restructuring Review',
    meeting_date: '2026-01-15',
    venue: 'Boardroom A / Hybrid',
    attendees: ['Amara Vance', 'David Okafor', 'Maya Patel'],
    apologies: ['Lucas Kim'],
    next_meeting: '2026-02-15',
    audio_path: 'encrypted://meetings/q1-strategy-review.wav',
    transcript: [
      {
        speaker: 'Speaker 1 (Amara)',
        start_time: '00:00',
        text: 'Welcome everyone. Agenda includes Q1 budget approval, hiring freeze, and vendor contract renewal.',
      },
      {
        speaker: 'Speaker 1 (Amara)',
        start_time: '00:45',
        text: 'We will cut 20 staff in Finance in January, budget is 500k.',
      },
      {
        speaker: 'Speaker 2 (David)',
        start_time: '01:30',
        text: 'Agreed. Our vendor deal of $250k should be reviewed alongside the salary cap of $120,000 for new leads.',
      },
      {
        speaker: 'Speaker 2 (David)',
        start_time: '02:10',
        text: 'Also note the pending legal dispute with Acme Corp regarding the MSA.',
      },
      {
        speaker: 'Speaker 3 (Maya)',
        start_time: '03:00',
        text: 'Maya will prepare the revised department timeline by Friday and share updates with ops@securemeet.local.',
      },
      {
        speaker: 'Speaker 1 (Amara)',
        start_time: '03:40',
        text: 'Confirmed: we will proceed with the public product launch schedule for Q2.',
      },
    ],
  });

  return service;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const store = new JsonStore();
  seedDemoData(store);
  console.log('Seeded SecureMeet demo data successfully.');
  console.log('Demo accounts (password: password123):');
  console.log('  Level 1 (Admin/CEO):    admin@securemeet.local');
  console.log('  Level 2 (Manager/HOD):  manager@securemeet.local');
  console.log('  Level 3 (Staff/Member): staff@securemeet.local');
  console.log('  Level 4 (Guest/Intern): guest@securemeet.local');
}
