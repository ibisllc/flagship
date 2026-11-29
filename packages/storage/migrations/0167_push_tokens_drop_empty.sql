-- A push registration with an empty provider token can never be delivered to: Android's join stored one per joined
-- phone (platform fcm), and every push to the account then cost one refusal from the push service. `.com` refuses
-- an empty token now; the rows already stored are dropped. A device's next registration takes its quarantine from
-- its device-added audit row.
--
-- Re-runnable: nothing matches once they are gone.
DELETE FROM push_tokens WHERE TRIM(provider_token) = '';
