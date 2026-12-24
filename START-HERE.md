# Start here: Task 3, Threat Hunt in DNS Logs

This is all you need for your certificate. `README.md` describes the full project. It is optional, for those who want to do more.

## Steps

1. **Learn what DNS is.** Each time a computer opens a website, it first asks for the address. These questions are saved in a log. Read the first page of HUNT-BRIEF.md.
2. **Look at the log.** Run starter/first_look.py. It opens the two packed files in the folder logs. What do you see in one line?
3. **Count the questions.** With Python or a spreadsheet: which 20 domains were asked most, and which 10 devices asked most?
4. **Remove the normal ones.** network/known_services.csv lists services that the company uses. Take them out. What is left?
5. **Look for strange things.** Does a device ask the same unknown domain again and again at the same distance in time? Are there very long names with random letters?
6. **Write one finding.** Which device is it (network/assets.csv and network/dhcp_leases.csv), which domain, when, and why is it strange? Write 6 to 8 sentences and say what you would do next.

## What you submit

- One public link to your notebook or sheet with the counts and your finding (Google Drive or GitHub)

Write this title at the top of your work: **Task 3: Threat Hunt in DNS Logs**

Paste one link that opens without signing in into Task 3 on your Torodo dashboard. More links go into the note for your reviewer.

## What your reviewer looks for

- The normal services were removed first.
- The finding names a device, a domain and the times.
- The explanation says why it is strange.
