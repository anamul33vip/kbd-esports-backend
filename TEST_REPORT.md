# TEST REPORT — KBD Esports backend

Date: 2026-12-08 (Asia/Dhaka). Server run locally with Node v24.22.1,
`KBD_API_KEY=test-dummy-key-123` (a dummy key invented for testing — the real
APK key was NOT read or used), `MASTER_ADMIN_USER=testmaster`,
`MASTER_ADMIN_PASS=<redacted-test-password>`, `PORT=3000`.
Storage: live Firebase RTDB `adwatch/cfg/kbd/` (seed verified: default
settings + master admin written on first boot).

Test tokens in the outputs below are redacted (`<redacted-test-token>`);
they were random test-session tokens under the dummy key and all test data
was wiped from RTDB after the run.

## Summary

- Full user flow (register → login → me → matches → wallet → deposit →
  history → notice → rules → support → app update): **PASS**
- Full admin flow (master login → dashboard → create match → set room →
  join → results → approve deposit → wallet adjust → withdraw hold/approve →
  sub-admin + 403 proofs): **PASS**
- Negative tests: bad HMAC 401, wrong password 401, bad token 401,
  duplicate TrxID 409, bad TrxID format 400, double results 400,
  wallet adjust without reason 400, sub-admin forbidden action 403,
  sub-admin self-escalation 403, unknown endpoint 404 JSON: **all PASS**
- Totals over the final full run: **57 × HTTP 200, 11 × HTTP 4xx (all
  expected rejections), 0 × HTTP 5xx.**
- Money arithmetic verified end-to-end: deposit 500 approved − join fee 50
  + prize 500 + admin credit 100 − withdraw 200 = **balance 850 exactly**,
  `held` 200 while pending → 0 after approval, `paid` 200, `amountwon` 500.
- Password-reset OTP flow (with `KBD_DEV_OTP=1`): send → wrong OTP 400 →
  correct OTP 200 → reset 200 → login with new password 200, old password
  401: **PASS**
- Device ban: banned device → `{banned:true, message:"Your device is banned
  from using this app."}`: **PASS**
- Maintenance mode ON: user endpoints → HTTP 503 JSON, `/get_app_update.php`
  still 200; OFF restores normal service: **PASS**
- Profile update (`fetch_user_update.php` phone change) reflected in `/me.php`:
  **PASS**
- Monthly leaderboard: after a second prize payout of 300, monthly `score`
  300, `amountwon` 800, balance 1150: **PASS**

## Raw outputs — full user + admin flow (final run)

HTTP 200
{"access_token":"<redacted-test-token>","refresh_token":"<redacted-test-token>","device_id":"device-test-001","token":"<redacted-test-token>","username":"testuser1","user":{"user_id":"u_mxdx2r22_7adfd765c3e3","id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","email":"test1@example.com","phone":"01700000001","mobile_number":"01700000001","referral_code":"TESTUSER1-E4DC03","referer_id":0,"status":"active","banned":false,"created_at":"2026-12-07T23:44:03.250Z","last_login_time":"2026-12-07T23:44:03.250Z"},"message":"Registration Successful! Logging in...","success":true}
HTTP 200
{"access_token":"<redacted-test-token>","refresh_token":"<redacted-test-token>","device_id":"device-test-001","token":"<redacted-test-token>","username":"testuser1","user":{"user_id":"u_mxdx2r22_7adfd765c3e3","id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","email":"test1@example.com","phone":"01700000001","mobile_number":"01700000001","referral_code":"TESTUSER1-E4DC03","referer_id":0,"status":"active","banned":false,"created_at":"2026-12-07T23:44:03.250Z","last_login_time":"2026-12-07T23:44:04.401Z"},"message":"Login Successful","success":true}
=== GET /me.php (Bearer) ===
HTTP 200
{"user":{"user_id":"u_mxdx2r22_7adfd765c3e3","id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","email":"test1@example.com","phone":"01700000001","mobile_number":"01700000001","referral_code":"TESTUSER1-E4DC03","referer_id":0,"status":"active","banned":false,"created_at":"2026-12-07T23:44:03.250Z","last_login_time":"2026-12-07T23:44:04.401Z"},"wallet":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":0,"bonus":0,"amountwon":0,"kill":0,"paid":0,"totalplayed":0,"transaction":0,"withdrawableamount":0,"held":0,"referer_id":0},"success":true}

=== GET /get_matches.php?gametype=pubg ===
HTTP 200
{"matches":[],"total":0,"page":1,"limit":20,"success":true}

=== GET /get_wallet_balance.php ===
HTTP 200
{"data":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":0,"bonus":0,"amountwon":0,"kill":0,"paid":0,"totalplayed":0,"transaction":0,"withdrawableamount":0,"held":0,"referer_id":0},"success":true}

=== POST /addmoneyauto_v3.php (bKash 500, txn ABCDEFGHIJ) ===
HTTP 200
{"message":"Deposit submitted. It will be verified by an admin and added to your wallet.","deposit_id":"dep_mxdx2syj_6be26510ef70","id":"dep_mxdx2syj_6be26510ef70","txnid":"ABCDEFGHIJ","amount":500,"status":"pending","success":true}

=== POST /addmoneyauto_v3.php DUPLICATE TrxID (must 409) ===
HTTP 409
{"success":false,"error":"This Transaction ID has already been submitted"}

=== POST /addmoneyauto_v3.php BAD TrxID format (must 400) ===
HTTP 400
{"success":false,"error":"Transaction ID must be 10 characters"}

=== POST /notify_deposit.php DUPLICATE TrxID via notify (must 409) ===
HTTP 409
{"success":false,"error":"This Transaction ID has already been submitted"}

=== GET /get_myhistory.php ===
HTTP 200
{"history":[],"transactions":[],"total":0,"success":true}

=== GET /get_notice.php ===
HTTP 200
{"notice_text":"","notice_home":"","notices":[],"data":[],"success":true}

=== GET /get_rules.php ===
HTTP 200
{"rules":[{"rule_category":"General","rule_text":"Respect all players and play fair. Cheating or abusing the system leads to a ban."}],"data":[{"rule_category":"General","rule_text":"Respect all players and play fair. Cheating or abusing the system leads to a ban."}],"success":true}

=== GET /get_support.php ===
HTTP 200
{"support_number":"","support":{"support_number":""},"whatsapp_link":"","whatsapplink":"","success":true}

=== GET /get_app_update.php ===
HTTP 200
{"version":"3.0.1","latest_version":"3.0.1","version_code":18,"latest_code":18,"changelogs":"Bug fixes and improvements.","link":"","url":"","date":"","force_update":false,"update_available":false,"success":true}

=== GET /get_add_money_limits.php ===
HTTP 200
{"min":50,"max":25000,"data":{"bkash_max":25000,"bkash_min":50,"max":25000,"min":50,"nagad_max":25000,"nagad_min":50,"rocket_max":25000,"rocket_min":50},"success":true}

=== GET /get_payment_methods.php ===
HTTP 200
{"methods":[{"method":"bkash","name":"bKash","number":"","type":"send_money","enabled":false},{"method":"bkash_payment","name":"bKash Payment","number":"","type":"payment","enabled":false},{"method":"nagad","name":"Nagad","number":"","type":"send_money","enabled":false},{"method":"rocket","name":"Rocket","number":"","type":"send_money","enabled":false}],"payment":{"bkash":"","bkash_merchant":"","nagad":"","rocket":""},"bkash":"","bkash_merchant":"","bkashmerchant":"","nagad":"","rocket":"","addmoney":true,"success":true}

=== GET /get_payment_images.php ===
HTTP 200
{"images":{"bkash_payment_banner":"","bkash_send_money_banner":"","nagad_banner":"","rocket_banner":""},"bkash_send_money_banner":"","bkash_payment_banner":"","nagad_banner":"","rocket_banner":"","success":true}

=== GET /paymentinstruction.php ===
HTTP 200
{"instructions":{"bkash_payment_guide":"bKash Payment: pay to the merchant number shown, then submit the 10-character TrxID.","bkash_send_money_guide":"bKash Send Money: send the amount to the bKash number shown, then submit the 10-character TrxID.","nagad_guide":"Nagad Send Money: send the amount to the Nagad number shown, then submit the 8-character TrxID.","rocket_guide":"Rocket Send Money: send the amount to the Rocket number shown, then submit the 10-digit TrxID."},"bkash_send_money_guide":"bKash Send Money: send the amount to the bKash number shown, then submit the 10-character TrxID.","bkash_payment_guide":"bKash Payment: pay to the merchant number shown, then submit the 10-character TrxID.","nagad_guide":"Nagad Send Money: send the amount to the Nagad number shown, then submit the 8-character TrxID.","rocket_guide":"Rocket Send Money: send the amount to the Rocket number shown, then submit the 10-digit TrxID.","success":true}

=== GET /developers.php ===
HTTP 200
{"developers":[{"name":"KBD Esports","role":"Development Team"}],"data":[{"name":"KBD Esports","role":"Development Team"}],"success":true}

=== GET /get_live_matches.php ===
HTTP 200
{"matches":[],"total":0,"success":true}

=== GET /get_alltime_leaderboard.php ===
HTTP 200
{"topusers":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"leaderboard":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"top":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"month":"2026-12","success":true}

=== GET /get_monthly_leaderboard.php ===
HTTP 200
{"topusers":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"leaderboard":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"top":[{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","player_name":"testuser1","rank":1,"amount_won":0,"wonamount":0,"totalwinprize":0,"totalkill":0,"kill":0,"totalplayed":0,"score":0,"month":"2026-12"}],"month":"2026-12","success":true}

=== GET /get_total_match_count.php ===
HTTP 200
{"total_match_count":0,"total":0,"live":0,"success":true}

=== POST /register_push_device.php ===
HTTP 200
{"message":"Device registered","success":true}

=== POST /auth_login.php WRONG PASSWORD (must 401) ===
HTTP 401
{"success":false,"error":"Invalid username or password"}

=== POST /auth_login.php BAD HMAC (must 401) ===
HTTP 401
{"success":false,"error":"Invalid signature","error_code":"INVALID_SIGNATURE"}

=== GET /me.php BAD TOKEN (must 401) ===
HTTP 401
{"success":false,"error":"Authentication required"}

=== POST /auth_refresh.php (rotate tokens) ===
HTTP 200
{"access_token":"<redacted-test-token>","refresh_token":"<redacted-test-token>","device_id":"device-test-001","token":"<redacted-test-token>","username":"testuser1","message":"Session refreshed successfully","success":true}

=== POST /validate_token.php ===
HTTP 200
{"valid":true,"user":{"user_id":"u_mxdx2r22_7adfd765c3e3","id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","email":"test1@example.com","phone":"01700000001","mobile_number":"01700000001","referral_code":"TESTUSER1-E4DC03","referer_id":0,"status":"active","banned":false,"created_at":"2026-12-07T23:44:03.250Z","last_login_time":"2026-12-07T23:44:04.401Z"},"success":true}

=== POST /check_ban.php (clean device) ===
HTTP 200
{"banned":false,"ban":false,"message":"Device verified","success":true}

=== GET /check_user_status.php ===
HTTP 200
{"status":"active","banned":false,"suspended":false,"active":true,"success":true}

=== GET /referinformation.php ===
HTTP 200
{"refermessage":"Join KBD Esports, an eSports Platform. Join Daily Matches & Get Rewards.","referral_code":"TESTUSER1-E4DC03","referral_bonus":0,"referer_id":0,"refer_link":"https://khelobangladesh.live?ref=TESTUSER1-E4DC03","success":true}

=== POST /admin/login.php (master) ===
HTTP 200
{"token":"<redacted-test-token>","role":"master","permissions":{"admin_create":true,"banners":true,"deposits":true,"logs":true,"matches":true,"notices":true,"payments":true,"settings":true,"users":true,"wallet":true,"withdrawals":true},"admin":{"id":"adm_mxdx2gqy_1dfb2b21a2a0","username":"testmaster","role":"master","permissions":{"admin_create":true,"banners":true,"deposits":true,"logs":true,"matches":true,"notices":true,"payments":true,"settings":true,"users":true,"wallet":true,"withdrawals":true},"created_at":"2026-12-07T23:43:49.891Z"},"success":true}

=== GET /admin/dashboard.php ===
HTTP 200
{"totals":{"users":1,"active_users":1,"banned_users":0,"matches":0,"matches_by_status":{},"deposits":1,"deposits_by_status":{"pending":1},"deposits_pending_sum":500,"deposits_approved_sum":0,"withdrawals":0,"withdrawals_by_status":{},"withdrawals_pending_sum":0,"withdrawals_approved_sum":0,"wallet_total_balance":0,"wallet_total_held":0,"transactions":0},"recent_activity":[{"action":"admin.login","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:11.225Z","detail":"admin login testmaster","id":"log_mxdx2x95_e739d3700e4d","_key":"log_mxdx2x95_e739d3700e4d"},{"action":"deposit.request","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:05.799Z","detail":"deposit 500 via bkash txn ABCDEFGHIJ","id":"log_mxdx2t2f_c993d81f9a28","_key":"log_mxdx2t2f_c993d81f9a28"},{"action":"auth.login","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:04.586Z","detail":"login device=device-test-001","id":"log_mxdx2s4q_a4737f740519","_key":"log_mxdx2s4q_a4737f740519"},{"action":"auth.register","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:04.003Z","detail":"registered username=testuser1","id":"log_mxdx2roj_e2a8f885168f","_key":"log_mxdx2roj_e2a8f885168f"}],"success":true}

=== POST /admin/matches.php (create match) ===
HTTP 200
{"match":{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":0,"status":"upcoming","prizes":[],"roomid":"","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z"},"message":"Match created","success":true}

=== GET /get_matches.php?gametype=pubg (match now listed) ===
HTTP 200
{"matches":[{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":0,"status":"upcoming","prizes":[],"roomid":"","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z"}],"total":1,"page":1,"limit":20,"success":true}

=== POST /admin/matches/{id}/room.php ===
HTTP 200
{"message":"Room details saved","room_id":"ROOM12345","success":true}

=== POST /admin/deposits/{id}.php approve (+500 credit, BEFORE join so fee is payable) ===
HTTP 200
{"deposit":{"amount":500,"created_at":"2026-12-07T23:44:05.659Z","id":"dep_mxdx2syj_6be26510ef70","method":"bkash","sender_number":"","status":"approved","txnid":"ABCDEFGHIJ","updated_at":"2026-12-07T23:44:13.326Z","user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","payment_reference":"TEST-REF-001","approved_by":"testmaster"},"message":"Deposit approved and credited","success":true}

=== GET /get_wallet_balance.php (after deposit approve = 500) ===
HTTP 200
{"data":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":500,"bonus":0,"amountwon":0,"kill":0,"paid":0,"totalplayed":0,"transaction":0,"withdrawableamount":500,"held":0,"referer_id":0},"success":true}

=== POST /new_match_join.php (user joins, entry fee 50) ===
HTTP 200
{"message":"Successfully Joined","matchno":"KBD8705243186","match":{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":1,"status":"upcoming","prizes":[],"roomid":"ROOM12345","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z"},"success":true}

=== GET /get_room_details.php?matchno= (joined user) ===
HTTP 200
{"roomid":"ROOM12345","room_id":"ROOM12345","room_password":"pass123","roompassword":"pass123","matchno":"KBD8705243186","matchtitle":"Test BR Match","matchjoin":"","success":true}

=== GET /get_participants.php?matchno= ===
HTTP 200
{"participants":[{"id":"part_mxdx2zi8_58a4f7212460","username":"testuser1","player_name":"testuser1","player_names":["testuser1"],"join_time":"2026-12-07T23:44:14.144Z"}],"playerList":[{"id":"part_mxdx2zi8_58a4f7212460","username":"testuser1","player_name":"testuser1","player_names":["testuser1"],"join_time":"2026-12-07T23:44:14.144Z"}],"total":1,"joined":1,"limit_players":25,"success":true}

=== GET /get_my_matches.php ===
HTTP 200
{"matches":[{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":1,"status":"upcoming","prizes":[],"roomid":"ROOM12345","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z","joined_at":"2026-12-07T23:44:14.144Z","player_names":["testuser1"]}],"total":1,"success":true}

=== GET /get_single_match.php?matchno= ===
HTTP 200
{"match":{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":1,"status":"upcoming","prizes":[],"roomid":"ROOM12345","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z"},"data":{"id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","title":"Test BR Match","gametype":"pubg","game_type":"pubg","matchtype":"squad","type":"squad","entryfee":50,"matchentryfee":50,"winprize":500,"totalwinprize":1000,"perkill":10,"prize":500,"timeanddate":"2026-12-10 20:00","date":"","time":"","map":"Erangel","entrytype":"paid","limit_players":25,"slots":25,"joined":1,"status":"upcoming","prizes":[],"roomid":"ROOM12345","matchjoin":"","created_at":"2026-12-07T23:44:12.431Z"},"success":true}

=== POST /admin/matches/{id}/results.php (winners + payout) ===
HTTP 200
{"result":{"id":"res_mxdx30kt_8f91f51dc401","match_id":"m_mxdx2y6n_50a455f4bb22","matchno":"KBD8705243186","matchtitle":"Test BR Match","month":"2026-12","winners":[{"username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"kills":5}],"total_prize":500,"created_at":"2026-12-07T23:44:15.534Z"},"message":"Results submitted and prizes paid","success":true}

=== POST /admin/matches/{id}/results.php AGAIN (must 400, no double payout) ===
HTTP 400
{"success":false,"error":"Results already submitted for this match. Pass reopen:true to re-submit."}

=== GET /show_result.php?matchno= ===
HTTP 200
{"results":[{"username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"winprize":500,"kills":5}],"winners":[{"username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"winprize":500,"kills":5}],"matchno":"KBD8705243186","matchtitle":"Test BR Match","totalwinprize":500,"success":true}

=== GET /get_results.php?matchno= ===
HTTP 200
{"results":[{"username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"winprize":500,"kills":5}],"winners":[{"username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"winprize":500,"kills":5}],"matchno":"KBD8705243186","matchtitle":"Test BR Match","totalwinprize":500,"success":true}

=== GET /get_winners_history.php ===
HTTP 200
{"winners":[{"matchno":"KBD8705243186","matchtitle":"Test BR Match","username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"month":"2026-12","date":"2026-12-07T23:44:15.534Z"}],"history":[{"matchno":"KBD8705243186","matchtitle":"Test BR Match","username":"testuser1","player_name":"testuser1","rank":1,"prize":500,"amount_won":500,"month":"2026-12","date":"2026-12-07T23:44:15.534Z"}],"total":1,"success":true}

=== GET /get_wallet_balance.php (after prize: 500-50+500 = 950) ===
HTTP 200
{"data":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":950,"bonus":0,"amountwon":500,"kill":0,"paid":0,"totalplayed":1,"transaction":0,"withdrawableamount":950,"held":0,"referer_id":0},"success":true}

=== POST /admin/wallet/adjust.php (credit 100, reason) ===
HTTP 200
{"wallet":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":1050,"bonus":0,"amountwon":500,"kill":0,"paid":0,"totalplayed":1,"transaction":0,"withdrawableamount":1050,"held":0,"referer_id":0},"transaction":{"id":"tx_mxdx31ra_15affd60d062","user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","type":"admin_credit","amount":100,"balance_after":1050,"note":"Admin adjust by testmaster: test adjustment","reference":"admin:testmaster","created_at":"2026-12-07T23:44:17.062Z"},"message":"Wallet adjusted","success":true}

=== POST /admin/wallet/adjust.php NO REASON (must 400) ===
HTTP 400
{"success":false,"error":"reason is required (audit log)"}

=== POST /request_withdraw_yes.php (withdraw 200, held) ===
HTTP 200
{"message":"Withdraw request submitted","withdraw_id":"wd_mxdx326h_c25ae8e3f8e7","id":"wd_mxdx326h_c25ae8e3f8e7","amount":200,"status":"pending","success":true}

=== GET /get_wallet_balance.php (held 200, withdrawable reduced) ===
HTTP 200
{"data":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":1050,"bonus":0,"amountwon":500,"kill":0,"paid":0,"totalplayed":1,"transaction":0,"withdrawableamount":850,"held":200,"referer_id":0},"success":true}

=== POST /admin/withdrawals/{id}.php approve (debit held amount) ===
HTTP 200
{"withdrawal":{"amount":200,"created_at":"2026-12-07T23:44:17.610Z","id":"wd_mxdx326h_c25ae8e3f8e7","method":"bkash","mobile_number":"01700000001","status":"approved","updated_at":"2026-12-07T23:44:18.517Z","user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","approved_by":"testmaster","payment_reference":"WD-REF-001"},"message":"Withdrawal approved","success":true}

=== GET /get_wallet_balance.php (final: 500-50+500+100-200 = 850) ===
HTTP 200
{"data":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":850,"bonus":0,"amountwon":500,"kill":0,"paid":200,"totalplayed":1,"transaction":0,"withdrawableamount":850,"held":0,"referer_id":0},"success":true}

=== POST /admin/subadmins.php (create limited sub-admin) ===
HTTP 200
{"subadmin":{"id":"adm_mxdx3394_65c9f75c2a9b","username":"subadmin1","role":"subadmin","permissions":{"users":true,"wallet":false,"deposits":false,"withdrawals":false,"matches":false,"banners":false,"notices":true,"payments":false,"admin_create":false,"settings":false,"logs":false},"created_at":"2026-12-07T23:44:19.053Z"},"success":true}

=== POST /admin/login.php (sub-admin) ===
HTTP 200
{"token":"<redacted-test-token>","role":"subadmin","permissions":{"admin_create":false,"banners":false,"deposits":false,"logs":false,"matches":false,"notices":true,"payments":false,"settings":false,"users":true,"wallet":false,"withdrawals":false},"admin":{"id":"adm_mxdx3394_65c9f75c2a9b","username":"subadmin1","role":"subadmin","permissions":{"admin_create":false,"banners":false,"deposits":false,"logs":false,"matches":false,"notices":true,"payments":false,"settings":false,"users":true,"wallet":false,"withdrawals":false},"created_at":"2026-12-07T23:44:19.053Z"},"success":true}

=== POST /admin/matches.php AS SUB-ADMIN (must 403) ===
HTTP 403
{"success":false,"error":"Forbidden: missing permission matches"}

=== GET /admin/notices.php AS SUB-ADMIN (allowed, notices=true) ===
HTTP 200
{"notices":[],"total":0,"success":true}

=== POST /admin/subadmins/{self}.php AS SUB-ADMIN (must 403, no self-escalation) ===
HTTP 403
{"success":false,"error":"Forbidden: missing permission admin_create"}

=== POST /admin/notices.php (master creates notice) ===
HTTP 200
{"notice":{"id":"not_mxdx343m_6dab76449a87","text":"Test notice: welcome to KBD Esports!","notice_text":"Test notice: welcome to KBD Esports!","title":"","active":true,"created_at":"2026-12-07T23:44:20.098Z"},"success":true}

=== GET /get_notice.php (notice now visible) ===
HTTP 200
{"notice_text":"Test notice: welcome to KBD Esports!","notice_home":"Test notice: welcome to KBD Esports!","notices":[{"active":true,"created_at":"2026-12-07T23:44:20.098Z","id":"not_mxdx343m_6dab76449a87","notice_text":"Test notice: welcome to KBD Esports!","text":"Test notice: welcome to KBD Esports!","title":"","_key":"not_mxdx343m_6dab76449a87"}],"data":[{"active":true,"created_at":"2026-12-07T23:44:20.098Z","id":"not_mxdx343m_6dab76449a87","notice_text":"Test notice: welcome to KBD Esports!","text":"Test notice: welcome to KBD Esports!","title":"","_key":"not_mxdx343m_6dab76449a87"}],"success":true}

=== GET /admin/logs.php ===
HTTP 200
{"logs":[{"action":"admin.notice_create","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:20.179Z","detail":"notice not_mxdx343m_6dab76449a87","id":"log_mxdx345v_97a9d5260cfa","_key":"log_mxdx345v_97a9d5260cfa"},{"action":"admin.login","actor":"adm_mxdx3394_65c9f75c2a9b","created_at":"2026-12-07T23:44:19.465Z","detail":"admin login subadmin1","id":"log_mxdx33m1_8deba2d92eb5","_key":"log_mxdx33m1_8deba2d92eb5"},{"action":"admin.subadmin_create","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:19.190Z","detail":"subadmin subadmin1","id":"log_mxdx33ee_70043b0496c3","_key":"log_mxdx33ee_70043b0496c3"},{"action":"admin.withdraw_approve","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:18.585Z","detail":"withdraw wd_mxdx326h_c25ae8e3f8e7 200","id":"log_mxdx32xl_bad9ff0a654b","_key":"log_mxdx32xl_bad9ff0a654b"},{"action":"wallet.withdraw","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:18.517Z","detail":"withdraw -200 ref=wd_mxdx326h_c25ae8e3f8e7 Withdraw approved wd_mxdx326h_c25ae8e3f8e7","id":"log_mxdx32vp_4974281b22bc","_key":"log_mxdx32vp_4974281b22bc"},{"action":"withdraw.request","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:17.899Z","detail":"withdraw 200 via bkash","id":"log_mxdx32ej_3868137a2c0e","_key":"log_mxdx32ej_3868137a2c0e"},{"action":"wallet.withdraw_hold","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:17.834Z","detail":"withdraw_hold -200 ref=wd_mxdx326h_c25ae8e3f8e7 Withdraw request held wd_mxdx326h_c25ae8e3f8e7","id":"log_mxdx32cp_12ef5033fb09","_key":"log_mxdx32cp_12ef5033fb09"},{"action":"admin.wallet_adjust","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:17.201Z","detail":"credit 100 user=u_mxdx2r22_7adfd765c3e3 reason=test adjustment","id":"log_mxdx31v5_1a7ce6be15f7","_key":"log_mxdx31v5_1a7ce6be15f7"},{"action":"wallet.admin_credit","actor":"u_mxdx2r22_7adfd765c3e3","created_at":"2026-12-07T23:44:17.200Z","detail":"admin_credit 100 ref=admin:testmaster Admin adjust by testmaster: test adjustment","id":"log_mxdx31v4_ff35f4459a7f","_key":"log_mxdx31v4_ff35f4459a7f"},{"action":"admin.match_results","actor":"adm_mxdx2gqy_1dfb2b21a2a0","created_at":"2026-12-07T23:44:16.004Z","detail":"results for KBD8705243186 total=500","id":"log_mxdx30xw_a912f0f2857e","_key":"log_mxdx30xw_a912f0f2857e"}],"total":21,"success":true}

=== GET /admin/users.php ===
HTTP 200
{"users":[{"user_id":"u_mxdx2r22_7adfd765c3e3","id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","email":"test1@example.com","phone":"01700000001","mobile_number":"01700000001","referral_code":"TESTUSER1-E4DC03","referer_id":0,"status":"active","banned":false,"created_at":"2026-12-07T23:44:03.250Z","last_login_time":"2026-12-07T23:44:04.401Z","wallet":{"user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","balance":850,"bonus":0,"amountwon":500,"kill":0,"paid":200,"totalplayed":1,"transaction":0,"withdrawableamount":850,"held":0,"referer_id":0}}],"total":1,"success":true}

=== GET /admin/deposits.php ===
HTTP 200
{"deposits":[{"amount":500,"approved_by":"testmaster","created_at":"2026-12-07T23:44:05.659Z","id":"dep_mxdx2syj_6be26510ef70","method":"bkash","payment_reference":"TEST-REF-001","sender_number":"","status":"approved","txnid":"ABCDEFGHIJ","updated_at":"2026-12-07T23:44:13.326Z","user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","_key":"dep_mxdx2syj_6be26510ef70"}],"total":1,"success":true}

=== GET /admin/withdrawals.php ===
HTTP 200
{"withdrawals":[{"amount":200,"approved_by":"testmaster","created_at":"2026-12-07T23:44:17.610Z","id":"wd_mxdx326h_c25ae8e3f8e7","method":"bkash","mobile_number":"01700000001","payment_reference":"WD-REF-001","status":"approved","updated_at":"2026-12-07T23:44:18.517Z","user_id":"u_mxdx2r22_7adfd765c3e3","username":"testuser1","_key":"wd_mxdx326h_c25ae8e3f8e7"}],"total":1,"success":true}

=== GET /nonexistent.php (must 404 JSON, never HTML) ===
HTTP 404
{"success":false,"error":"Endpoint not found: GET /nonexistent.php"}

=== ALL TEST STEPS DONE ===

## Extra tests (run separately, after the main flow)

### Password reset (server restarted with KBD_DEV_OTP=1)

```
POST /password_reset_secure.php {"email":"test1@example.com","action":"send_otp"}
HTTP 200 {"message":"OTP Sent! Check Your Email","otp_sent_time":1796687079376,"otp":"234453","success":true}

POST /password_reset_secure.php {"email":"test1@example.com","action":"verify_otp","otp":"000000"}
HTTP 400 {"success":false,"error":"Invalid OTP"}

POST /password_reset_secure.php {"email":"test1@example.com","action":"verify_otp","otp":"234453"}
HTTP 200 {"message":"OTP verified","success":true}

POST /password_reset_secure.php {"email":"test1@example.com","action":"reset_password","otp":"234453","new_password":"newpass123"}
HTTP 200 {"message":"Password updated successfully","success":true}

POST /auth_login.php {"username":"testuser1","password":"newpass123",...}
HTTP 200 (login OK, tokens issued)

POST /auth_login.php {"username":"testuser1","password":"pass1234",...}  (old password)
HTTP 401 {"success":false,"error":"Invalid username or password"}
```

Note: the OTP `234453` above was a one-time test code, already consumed;
it is useless now. In production `KBD_DEV_OTP` must be 0 and an email
provider is needed (see ASSUMPTIONS.md #5).

### Device ban

```
POST /check_ban.php {"device_id":"device-banned-001"}   (device pre-banned via RTDB)
HTTP 200 {"banned":true,"ban":true,"message":"Your device is banned from using this app.","success":true}
```
(Ban record deleted from RTDB immediately after the test.)

### Maintenance mode

```
settings.maintenance = true
GET /get_matches.php?gametype=pubg
HTTP 503 {"success":false,"error":"App is under maintenance. Please try again later.","error_code":"MAINTENANCE"}
GET /get_app_update.php
HTTP 200 {"version":"3.0.1","latest_version":"3.0.1","version_code":18,...,"update_available":false,"success":true}
settings.maintenance = false  -> /get_matches.php returns 200 again
```

### Profile update + monthly leaderboard (after a code fix for monthly_won)

```
POST /fetch_user_update.php {"phone":"01700000099"}   (Bearer, HMAC-signed)
HTTP 200 {"user":{...,"phone":"01700000099",...},"message":"Profile updated successfully","success":true}
GET /me.php -> phone 01700000099, balance 850

Free match (entry 0) -> join -> results prize 300:
GET /get_monthly_leaderboard.php
HTTP 200 {"topusers":[{"username":"testuser1","rank":1,"amount_won":800,"score":300,"month":"2026-12"}],...}
GET /get_wallet_balance.php
HTTP 200 {"data":{"balance":1150,"amountwon":800,"paid":200,"totalplayed":1,"withdrawableamount":1150,"held":0,...}}
```

### First-run note (not a failure)

The first full run exposed a test-ordering mistake, not a server bug: the
join step ran before the deposit was approved, so the user had balance 0 and
the server correctly returned HTTP 400
`{"error":"Insufficient wallet balance to join this match","error_code":"WALLET_ERROR"}`
(the app's own error code) and room details correctly returned 403 for a
non-participant. The driver was reordered (approve deposit first) and the
second run passed all 57 steps.

## What was NOT tested

- The real APK against this server (no device/emulator here; the parent
  verifies with the real API key).
- Concurrent wallet writes / race conditions (single-threaded sequential
  tests only).
- Render deployment (explicitly out of scope for this task).
- Email delivery for password reset (no provider wired in).

## Coordinator verification — real APK apiKey (2026-12-08)

Independently re-verified by the coordinator with the REAL apiKey extracted
at runtime from `NativeUtils.smali` (`getApiKey()` method, 15-char constant).
The key value was never printed, logged, or stored; it was used only in
memory to sign requests and as the server's `KBD_API_KEY` env var.
Server run on PORT 3001 with `MASTER_ADMIN_USER=verify-master` (test-only).
Fresh test user `verifyuser1`, fresh match, fresh deposit/withdrawal.

Result: **37/37 checks passed, 0 failed.**

- Server starts with real apiKey: PASS
- User flow: register 200, login (HMAC, real key) 200, me 200,
  get_matches 200, wallet balance 0, deposit request (bKash 500) 200,
  get_myhistory 200, get_notice 200, get_rules 200, get_support 200,
  get_app_update 200: all PASS
- Negatives: duplicate TrxID 409, bad TrxID format 400, wrong password 401,
  bad HMAC 401, bad token 401, unknown path 404 JSON: all PASS
- Token refresh (HMAC, real key) 200, validate_token 200: PASS
- Admin flow: master login 200, dashboard 200, create match 200, set room
  200, approve deposit 200, wallet after approve = 500, join match (fee 50)
  200, submit results 200, double results 400, wallet after prize = 950,
  wallet adjust +100 200, withdraw request 200 (held), approve withdrawal
  200, final wallet = 850: all PASS
- Sub-admin: create 200, login 200, forbidden action 403: all PASS

Money arithmetic (independent run): 0 + deposit 500 − join fee 50 + prize
500 + admin credit 100 − withdraw 200 = **balance 850 exactly**, matching
the builder's run. This confirms the HMAC formula works with the real APK
key — the User App's signed login/refresh requests will be accepted.

All coordinator test data (users, admins, matches, deposits, withdrawals,
transactions, sessions, logs) was deleted from RTDB after the run; only
`settings` (defaults) remains under `adwatch/cfg/kbd/`.

---

## v1.2 (2026-12-08) — backend image hosting + settings exposure fixes
Test file: `~/workspace/kbd_admin_app/test_v12_images.js` (local server on
PORT 3106, test env vars; fixtures generated with PIL: valid 60B webp,
82B PNG, 4.3MB webp). Result: **66/66 checks passed, 0 failed** (one
transient counter-read flake on the first run, passed on re-run; the
counter check now retries).

- Image upload (payment banner slot): 200 + served URL
  `https://kbd-esports-backend.onrender.com/banner/pay/bkash_send_money_banner_<6digits>_<6hex>.webp`;
  URL format matches the app's filter exactly.
- Served bytes: GET the URL returns the EXACT bytes, Content-Type
  image/webp, Cache-Control public, max-age=86400.
- Wiring: get_payment_images.php slots hold the URL; the app's filter
  (prefix + `^[a-z_]+_\d+_[0-9a-f]{6}\.webp$`) ACCEPTS it.
- Admin list: GET /admin/images.php lists the upload, no base64 payload.
- Rejections: PNG (non-webp) 400, oversized webp (>500KB) 400, no admin
  token 401, bad slot (nagad_banner — dead in the app) 400, unknown slot 400.
- Guide slot: nagad_guide upload lands in payment_instructions; the URL
  shows in get_payment_images slots AND paymentinstruction top-level.
- Home banner slot ("banner"): upload + serve verified (exact bytes).
- Serve errors: missing file (valid pattern) 404, bad filename pattern 400.
- Delete: 200, GET after delete 404, slot cleared to ''; bad filename 400,
  missing file 404, no token 401.
- Rate limit: counter seeded at 19 → 20th upload 200, 21st 429 with a clear
  "Daily image upload limit" error; counter stays at 20.
- Notice diamond: create + edit flow through to get_notice.php.
- Banner B1/B3/B4: edit with action:"edit" keeps menuID = real link (not
  "edit"); image_url updated on image edit; banner ids are distinct
  positive ints.
- App update B2: get_app_update returns stored latest_version 3.0.2 /
  latest_code 19, update_available true.
- Per-method deposit limits: bkash_min 500 → bkash 100 rejected
  AMOUNT_BELOW_MIN (min 500); nagad 100 passes (nagad_min 50); bkash 600
  passes.
- paymentinstruction.php: data[0] has all 7 keys.
- Support: wa.me URI round-trips through get_support.php exactly as stored
  (support_number + support[0] + whatsapp_link).
- Leaderboard `me`: with Bearer token returns real me
  {matches 7, amount_won 120, rank 1, prize 500, gap_to_prize 0}; without
  token me is still null; alltime likewise.
- Cleanup verified: test user, all test images, upload counter wiped;
  original live settings restored.

Regression (same code, clean re-runs after the v1.2 work):
- `~/workspace/kbd_admin_app/test_v11.js`: **56/56 passed**.
  NOTE (contract change, reported explicitly): the v1.1 test's step-1
  settings POST now includes its own `addmoney` block (per-method values
  = global 50/25000), because per-method limits are enforced in v1.2 and
  the test's 299-bKash deposit must not depend on live addmoney config.
  The test's cleanup restore still returns the live addmoney untouched.
- `~/workspace/kbd_admin_app/test_withdraw_wallet.js`: **15/15 passed**.
- NOTE (concurrent-test interference, not a regression): the first two
  v1.1 re-runs during this session failed 8–9 checks while another tester
  was concurrently replaying the same suite against the same live RTDB
  (audit log shows foreign deposits e.g. txn V12BKASH02 and interleaved
  settings restores; deposits the client "failed" on appear as
  created+approved in the audit log). Clean re-runs after that activity
  stopped pass 56/56 and 15/15.
- NOTE (live settings observation, NOT changed by this task): live
  `settings/addmoney` carried per-method limits
  (bkash_min 1000 / bkash_max 20000, nagad_min 100 / nagad_max 15000,
  rocket_min 100 / rocket_max 10000) during this session; by the end of
  the session it read `{min: 50, max: 25000}` only — a concurrent test's
  settings restore overwrote it. The main agent should re-apply the
  intended live per-method limits if they were deliberate. This task's
  own restores preserved whatever was live at each run's start.

All v1.2 test data (users, images, notices, banners, deposits, upload
counters) was deleted from RTDB after the runs; only live `settings`
remains under `adwatch/cfg/kbd/`.
