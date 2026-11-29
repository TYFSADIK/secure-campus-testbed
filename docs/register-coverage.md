# DCB register coverage

Rendered by `tools/render.py` from `campus/register-coverage.yaml`. The project names and
investment-area tags come from the public Defence Capabilities Blueprint catalogue; the
register's proposed requirements for every Real Property campus project are the same five,
and this one system meets them once, with a facility profile per kind of building.
Nothing here is a DND design, site or system.

## Demonstrated directly

| DCB # | Project | What here |
| --- | --- | --- |
| 89 | National Defence Secure Campus | the whole campus: network, security and facilities |
| 41 | Construct New Communications and Information Systems Building - Petawawa | 802.1X and MAB network access control |

## Demonstrated through a facility profile

| Profile | Zone in the lab | Inspections and limits | DCB projects |
| --- | --- | --- | --- |
| office | B1-LOBBY, B1-ADMIN | Fire extinguisher visual check, Emergency lighting test; temperature_c 18-26 | #1 21 Electronic Warfare Regiment - CFB Kingston<br>#34 Construct 2 Service Battalion Headquarters and Administration Company Facility - CFB Petawawa<br>#36 Construct CAF TC, 3 CDSB Edmonton, AB<br>#51 Edmonton Strategy<br>#33 Consolidate Military Family Resource Centre (MFRC) North Town Site - CFB Petawawa |
| secure-ops | B2-OPS, B2-SECURE, B2-QRA | Security sweep and door hardware check, Intrusion alarm walk test; temperature_c 18-26 | #72 Joint Task Force 2 Infrastructure<br>#25 Canadian Special Operations Training Centre Infrastructure (CSOTC) - Petawawa<br>#56 Future Combined Aerospace Operations Center Capability<br>#94 New Quick Reaction Area - Bagotville<br>#23 Canadian Joint Incident Response Unit / Infrastructure - Trenton |
| health | B3-CLINIC | Vaccine fridge temperature log review, Medical gas outlet check; temperature_c 18-25, fridge_c 2-8 | #38 Construct Health Services Centre - CFB Bagotville<br>#61 Health Services Centre - Gagetown<br>#62 Health Services Centre - Valcartier |
| lab | B3-LAB | Fume hood face velocity check, Eyewash station flush; temperature_c 18-25, fume_hood_mps 0.4-0.6 | #39 Construct Laboratory Facilities - DRDC ORC<br>#66 Infrastructure Renewal of DRDC - Valcartier<br>#53 Energetic Materials Property Test Lab - DRDC Valcartier<br>#93 Neurobehavioral Facility for Blast Injury Assessment - Suffield |
| hangar | B3-HANGAR | Foam fire suppression test, Hangar door safety edge test; fuel_vapour_lel_pct 10 | #2 427 SOAS Hangar Replacement, Petawawa<br>#4 Accommodate 436 Transport Squadron - 8 Wing Trenton<br>#9 AFEC Main Facility, CFB Bagotville<br>#35 Construct Ammunition Workshop - DRDC Valcartier<br>#110 Replace Refueling Tender Garage - 14 Wing Greenwood |
| accommodation | B3-QUARTERS | Smoke alarm test, Hot water temperature (legionella control); hot_water_c 60 | #10 AFEC Mess, Dining and Accomodations, CFB Bagotville<br>#37 Construct Cambrai Rd Training Quarters - Borden<br>#73 Junior Non-Commission Member Training Accommodation Facility, CFB Esquimalt<br>#40 Construct Multi-purpose Building (MPB) - Yellowknife<br>#106 Rehabilitate and Fit-up North Park Armoury - Halifax |
| utilities | B3-PLANT | Generator weekly test run, Switchgear infrared scan, Boiler pressure and safety valve check; feeder_load_pct 80, boiler_bar 1.0-2.5 | #59 Halifax Heating and Municipal Services Upgrades<br>#111 Replace underground electrical distribution system<br>#105 Recapitalize Roads And Utilities - 19 Wing Comox |
| magazine | B3-MAG | Lightning protection inspection, Intrusion alarm walk test; temperature_c 5-30, humidity_pct 70 | #104 Recap Magazine Area - CFAD Dundurn, SK |

**33 register entries** are covered.

## Not covered

Real Property entries whose work is civil engineering rather than a campus building:

- #3 A/B Jetty Recapitalization - Esquimalt
- #32 Consolidate Fleet Diving Unit (Pacific)
- #48 Defence of Canada Fighter Infrastructure
- #57 Greenwood Runway 12-30 Recapitalization
- #88 Nanisivik Naval Facility -Targeted Structural Repairs
- #107 Relocation of CF School of Aerospace Control Operations (CFSACO)
- #18 Camp Sustain (deployable camp sustainment)
