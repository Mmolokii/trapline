package bait

// Chromium profile schemas and built-in rows, as written by Google Chrome
// 158.0.8127.37 into a new profile on GitHub's macOS runner
// (browser-reference.yml run 46577998230; recorded in
// testdata/chromium/chrome-158.0.8127.37.json). Statements are in the order
// Chrome created them (rootpage order), so the file layout matches too.
//
// Update this file from a new reference run when Chrome changes a schema;
// TestChromeReference compares the decoy with a live Chrome.

var loginDataSchema = []string{
	"CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)",
	"CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0, sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR, date_last_filled INTEGER NOT NULL DEFAULT 0, actor_login_approved INTEGER NOT NULL DEFAULT 0, UNIQUE (origin_url, username_element, username_value, password_element, signon_realm))",
	"CREATE INDEX logins_signon ON logins (signon_realm)",
	"CREATE TABLE sync_entities_metadata (storage_key INTEGER PRIMARY KEY AUTOINCREMENT, metadata VARCHAR NOT NULL)",
	"CREATE TABLE sync_model_metadata (id INTEGER PRIMARY KEY AUTOINCREMENT, model_metadata VARCHAR NOT NULL)",
	"CREATE TABLE insecure_credentials (parent_id INTEGER REFERENCES logins ON UPDATE CASCADE ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED, insecurity_type INTEGER NOT NULL, create_time INTEGER NOT NULL, is_muted INTEGER NOT NULL DEFAULT 0, trigger_notification_from_backend INTEGER NOT NULL DEFAULT 0, UNIQUE (parent_id, insecurity_type))",
	"CREATE INDEX foreign_key_index ON insecure_credentials (parent_id)",
	"CREATE TABLE password_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL REFERENCES logins ON UPDATE CASCADE ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED, key VARCHAR NOT NULL, value BLOB, date_created INTEGER NOT NULL, confidential INTEGER, UNIQUE (parent_id, key))",
	"CREATE INDEX foreign_key_index_notes ON password_notes (parent_id)",
	"CREATE TABLE stats (origin_domain VARCHAR NOT NULL, username_value VARCHAR, dismissal_count INTEGER, update_time INTEGER NOT NULL, UNIQUE(origin_domain, username_value))",
	"CREATE INDEX stats_origin ON stats(origin_domain)",
}

var cookiesSchema = []string{
	"CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)",
	"CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,top_frame_site_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL,is_persistent INTEGER NOT NULL,priority INTEGER NOT NULL,samesite INTEGER NOT NULL,source_scheme INTEGER NOT NULL,source_port INTEGER NOT NULL,last_update_utc INTEGER NOT NULL,source_type INTEGER NOT NULL,has_cross_site_ancestor INTEGER NOT NULL)",
	"CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port)",
}

var webDataSchema = []string{
	"CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)",
	"CREATE TABLE web_app_manifest_section ( expire_date INTEGER NOT NULL DEFAULT 0, id VARCHAR, min_version INTEGER NOT NULL DEFAULT 0, fingerprints BLOB, method_name VARCHAR)",
	"CREATE TABLE token_service (service VARCHAR PRIMARY KEY NOT NULL,encrypted_token BLOB,binding_key BLOB,mtls_token_binding INTEGER)",
	"CREATE TABLE autocomplete (name VARCHAR, label VARCHAR, label_normalized VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY (name, label, value))",
	"CREATE INDEX autocomplete_name_label_normalized_value_lower ON autocomplete(name, label_normalized, value_lower)",
	"CREATE INDEX autocomplete_label_normalized_value_lower ON autocomplete(label_normalized, value_lower)",
	"CREATE INDEX autocomplete_value_date_last_used ON autocomplete(value, date_last_used)",
	"CREATE INDEX autocomplete_name_label_value ON autocomplete(name, label, value)",
	"CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY (name, value))",
	"CREATE INDEX autofill_name ON autofill(name)",
	"CREATE INDEX autofill_name_value_lower ON autofill(name, value_lower)",
	"CREATE TABLE addresses (guid VARCHAR PRIMARY KEY, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, date_modified INTEGER NOT NULL DEFAULT 0, language_code VARCHAR, label VARCHAR, initial_creator_id INTEGER DEFAULT 0, record_type INTEGER)",
	"CREATE TABLE address_type_tokens (guid VARCHAR, type INTEGER, value VARCHAR, verification_status INTEGER DEFAULT 0, observations BLOB, PRIMARY KEY (guid, type))",
	"CREATE TABLE autofill_ai_attributes (entity_guid TEXT NOT NULL, attribute_type TEXT NOT NULL, field_type INTEGER NOT NULL, value_encrypted BLOB NOT NULL, verification_status INTEGER NOT NULL, PRIMARY KEY (entity_guid, attribute_type, field_type))",
	"CREATE TABLE autofill_ai_entities (guid TEXT NOT NULL PRIMARY KEY, entity_type TEXT NOT NULL, nickname TEXT NOT NULL, record_type INTEGER DEFAULT 0, attributes_read_only INTEGER DEFAULT 0, frecency_override TEXT NOT NULL DEFAULT '')",
	"CREATE TABLE autofill_ai_entities_metadata (entity_guid TEXT NOT NULL PRIMARY KEY, use_count INTEGER DEFAULT 0, use_date INTEGER DEFAULT 0, date_modified INTEGER NOT NULL)",
	"CREATE TABLE autofill_ai_entities_metadata_wallet (entity_guid TEXT NOT NULL PRIMARY KEY, management_url TEXT NOT NULL, legal_message_token TEXT NOT NULL DEFAULT '')",
	"CREATE TABLE credit_cards (guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER NOT NULL DEFAULT 0, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR, nickname VARCHAR, is_user_confirmed INTEGER NOT NULL DEFAULT 0)",
	"CREATE TABLE local_ibans (guid VARCHAR PRIMARY KEY, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, value_encrypted VARCHAR, nickname VARCHAR)",
	"CREATE TABLE masked_credit_cards (id VARCHAR, name_on_card VARCHAR, network VARCHAR, last_four VARCHAR, exp_month INTEGER DEFAULT 0, exp_year INTEGER DEFAULT 0, bank_name VARCHAR, nickname VARCHAR, card_issuer INTEGER DEFAULT 0, instrument_id INTEGER DEFAULT 0, virtual_card_enrollment_state INTEGER DEFAULT 0, card_art_url VARCHAR, product_description VARCHAR, card_issuer_id VARCHAR, virtual_card_enrollment_type INTEGER DEFAULT 0, product_terms_url VARCHAR, card_info_retrieval_enrollment_state INTEGER DEFAULT 0, card_benefit_source INTEGER DEFAULT 0, card_creation_source INTEGER DEFAULT 0)",
	"CREATE TABLE server_card_metadata (id VARCHAR NOT NULL, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR)",
	"CREATE TABLE payments_customer_data (customer_id VARCHAR)",
	"CREATE TABLE server_card_cloud_token_data (id VARCHAR, suffix VARCHAR, exp_month INTEGER DEFAULT 0, exp_year INTEGER DEFAULT 0, card_art_url VARCHAR, instrument_token VARCHAR)",
	"CREATE TABLE offer_data (offer_id VARCHAR, offer_reward_amount VARCHAR, expiry INTEGER NOT NULL, offer_details_url VARCHAR, merchant_domain VARCHAR, promo_code VARCHAR, value_prop_text VARCHAR, see_details_text VARCHAR, usage_instructions_text VARCHAR, issue_time INTEGER NOT NULL)",
	"CREATE TABLE offer_merchant_domain (offer_id VARCHAR, merchant_domain VARCHAR)",
	"CREATE TABLE virtual_card_usage_data (id VARCHAR PRIMARY KEY, instrument_id INTEGER DEFAULT 0, merchant_domain VARCHAR, last_four VARCHAR)",
	"CREATE TABLE local_stored_cvc (guid VARCHAR PRIMARY KEY NOT NULL, value_encrypted VARCHAR NOT NULL, last_updated_timestamp INTEGER NOT NULL)",
	"CREATE TABLE server_stored_cvc (instrument_id INTEGER PRIMARY KEY NOT NULL, value_encrypted VARCHAR NOT NULL, last_updated_timestamp INTEGER NOT NULL)",
	"CREATE TABLE masked_bank_accounts (instrument_id INTEGER PRIMARY KEY NOT NULL, bank_name VARCHAR, account_number_suffix VARCHAR, account_type INTEGER DEFAULT 0, display_icon_url VARCHAR, nickname VARCHAR)",
	"CREATE TABLE masked_bank_accounts_metadata (instrument_id INTEGER NOT NULL, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0)",
	"CREATE TABLE masked_ibans (instrument_id VARCHAR PRIMARY KEY NOT NULL, prefix VARCHAR NOT NULL, suffix VARCHAR NOT NULL, nickname VARCHAR)",
	"CREATE TABLE masked_ibans_metadata (instrument_id VARCHAR PRIMARY KEY NOT NULL, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0)",
	"CREATE TABLE masked_credit_card_benefits (benefit_id VARCHAR PRIMARY KEY NOT NULL, instrument_id INTEGER NOT NULL DEFAULT 0, benefit_type INTEGER NOT NULL DEFAULT 0, benefit_category INTEGER NOT NULL DEFAULT 0, benefit_description VARCHAR NOT NULL, start_time INTEGER, end_time INTEGER)",
	"CREATE TABLE benefit_merchant_domains (benefit_id VARCHAR NOT NULL, merchant_domain VARCHAR NOT NULL)",
	"CREATE TABLE generic_payment_instruments (instrument_id INTEGER PRIMARY KEY NOT NULL, serialized_value_encrypted VARCHAR NOT NULL)",
	"CREATE TABLE payment_instrument_creation_options (id VARCHAR PRIMARY KEY NOT NULL, serialized_value_encrypted VARCHAR NOT NULL)",
	"CREATE TABLE loyalty_cards (loyalty_card_id TEXT PRIMARY KEY NOT NULL, merchant_name TEXT NOT NULL, program_name TEXT NOT NULL, program_logo TEXT NOT NULL, loyalty_card_number TEXT NOT NULL)",
	"CREATE TABLE loyalty_card_merchant_domain (loyalty_card_id VARCHAR, merchant_domain VARCHAR)",
	"CREATE TABLE valuables_metadata (valuable_id TEXT PRIMARY KEY NOT NULL, use_count INTEGER NOT NULL DEFAULT 0, use_date INTEGER NOT NULL DEFAULT 0)",
	"CREATE TABLE keywords (id INTEGER PRIMARY KEY,short_name VARCHAR NOT NULL,keyword VARCHAR NOT NULL,favicon_url VARCHAR NOT NULL,url VARCHAR NOT NULL,safe_for_autoreplace INTEGER,originating_url VARCHAR,date_created INTEGER DEFAULT 0,usage_count INTEGER DEFAULT 0,input_encodings VARCHAR,suggest_url VARCHAR,prepopulate_id INTEGER DEFAULT 0,created_by_policy INTEGER DEFAULT 0,last_modified INTEGER DEFAULT 0,sync_guid VARCHAR,alternate_urls VARCHAR,image_url VARCHAR,search_url_post_params VARCHAR,suggest_url_post_params VARCHAR,image_url_post_params VARCHAR,new_tab_url VARCHAR,last_visited INTEGER DEFAULT 0, created_from_play_api INTEGER DEFAULT 0, is_active INTEGER DEFAULT 0, starter_pack_id INTEGER DEFAULT 0, enforced_by_policy INTEGER DEFAULT 0, featured_by_policy INTEGER DEFAULT 0, url_hash BLOB)",
	"CREATE TABLE autofill_sync_metadata (model_type INTEGER NOT NULL, storage_key VARCHAR NOT NULL, value BLOB, PRIMARY KEY (model_type, storage_key))",
	"CREATE TABLE autofill_model_type_state (model_type INTEGER NOT NULL PRIMARY KEY, value BLOB)",
	"CREATE TABLE payment_method_manifest ( expire_date INTEGER NOT NULL DEFAULT 0, method_name VARCHAR, web_app_id VARCHAR)",
	"CREATE TABLE secure_payment_confirmation_browser_bound_key ( credential_id BLOB NOT NULL, relying_party_id TEXT NOT NULL, browser_bound_key_id BLOB, last_used TIMESTAMP, PRIMARY KEY (credential_id, relying_party_id))",
	"CREATE TABLE \"secure_payment_confirmation_instrument\" ( credential_id BLOB NOT NULL, relying_party_id VARCHAR NOT NULL, label VARCHAR NOT NULL, icon BLOB NOT NULL, date_created INTEGER NOT NULL DEFAULT 0, user_id BLOB, PRIMARY KEY (credential_id, relying_party_id))",
}

// keywordRow is one row of Web Data's keywords table, in column order, without
// url_hash (an encrypted hash, generated per install).
type keywordRow [27]string

// keywordColumns are the keywords columns before url_hash.
const keywordColumns = "id,short_name,keyword,favicon_url,url,safe_for_autoreplace,originating_url,date_created,usage_count,input_encodings,suggest_url,prepopulate_id,created_by_policy,last_modified,sync_guid,alternate_urls,image_url,search_url_post_params,suggest_url_post_params,image_url_post_params,new_tab_url,last_visited,created_from_play_api,is_active,starter_pack_id,enforced_by_policy,featured_by_policy"

// keywordInsert inserts a keywordRow and its url_hash.
const keywordInsert = "INSERT INTO keywords (" + keywordColumns + ", url_hash) VALUES (" +
	"?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"

// keywordRows are the search engines a new profile has: prepopulated engines
// (date_created 0) and the starter pack (@bookmarks, …; dated at profile
// creation, which the generator sets).
var keywordRows = []keywordRow{
	{"2", "Google", "google.com", "https://www.google.com/images/branding/product/ico/googleg_alldp.ico", "{google:baseURL}search?q={searchTerms}&{google:RLZ}{google:originalQueryForSuggestion}{google:assistedQueryStats}{google:searchFieldtrialParameter}{google:language}{google:prefetchSource}{google:searchClient}{google:sourceId}{google:searchSource}{google:contextualSearchVersion}ie={inputEncoding}", "1", "", "0", "0", "UTF-8", "{google:baseSuggestURL}{google:suggestPath}?{google:searchFieldtrialParameter}client={google:suggestClient}&gs_ri={google:suggestRid}&xssi=t&q={searchTerms}&{google:inputType}{google:omniboxFocusType}{google:cursorPosition}{google:currentPageUrl}{google:pageClassification}{google:clientCacheTimeToLive}{google:searchVersion}{google:sessionToken}{google:prefetchQuery}sugkey={google:suggestAPIKeyParameter}", "1", "0", "0", "485bf7d3-0215-45af-87dc-538868000001", "[\"{google:baseURL}#q={searchTerms}\",\"{google:baseURL}search#q={searchTerms}\",\"{google:baseURL}webhp#q={searchTerms}\",\"{google:baseURL}s#q={searchTerms}\",\"{google:baseURL}s?q={searchTerms}\"]", "{google:baseSearchByImageURL}upload", "", "", "encoded_image={google:imageThumbnail},image_url={google:imageURL},sbisrc={google:imageSearchSource},original_width={google:imageOriginalWidth},original_height={google:imageOriginalHeight},processed_image_dimensions={google:processedImageDimensions}", "", "0", "0", "0", "0", "0", "0"},
	{"3", "DuckDuckGo", "duckduckgo.com", "https://duckduckgo.com/favicon.ico", "https://duckduckgo.com/?q={searchTerms}", "1", "", "0", "0", "UTF-8", "https://duckduckgo.com/ac/?q={searchTerms}&type=list", "92", "0", "0", "485bf7d3-0215-45af-87dc-538868000092", "[]", "", "", "", "", "https://duckduckgo.com/chrome_newtab", "0", "0", "0", "0", "0", "0"},
	{"4", "Brave", "search.brave.com", "https://cdn.search.brave.com/serp/favicon.ico", "https://search.brave.com/search?q={searchTerms}", "1", "", "0", "0", "UTF-8", "https://search.brave.com/api/suggest?q={searchTerms}&rich=true&rich_verticals=true", "109", "0", "0", "485bf7d3-0215-45af-87dc-538868000109", "[]", "", "", "", "", "https://search.brave.com/chrome_newtab", "0", "0", "0", "0", "0", "0"},
	{"5", "Microsoft Bing", "bing.com", "https://www.bing.com/favicon.ico", "https://www.bing.com/search?q={searchTerms}", "1", "", "0", "0", "UTF-8", "https://www.bing.com/osjson.aspx?query={searchTerms}&language={language}", "3", "0", "0", "485bf7d3-0215-45af-87dc-538868000003", "[]", "https://www.bing.com/images/detail/search?iss=sbiupload&FORM=CHROMI#enterInsights", "", "", "imageBin={google:imageThumbnailBase64}", "https://www.bing.com/chrome/newtab", "0", "0", "0", "0", "0", "0"},
	{"6", "Ecosia", "ecosia.org", "https://cdn.ecosia.org/assets/images/ico/favicon.ico", "https://www.ecosia.org/search?q={searchTerms}", "1", "", "0", "0", "UTF-8", "https://ac.ecosia.org?q={searchTerms}&mkt={language}&type=list&language={language}", "101", "0", "0", "485bf7d3-0215-45af-87dc-538868000101", "[]", "", "", "", "", "https://www.ecosia.org/newtab/", "0", "0", "0", "0", "0", "0"},
	{"7", "Bookmarks", "@bookmarks", "", "chrome://bookmarks/?q={searchTerms}", "1", "", "13440573848199669", "0", "", "", "0", "0", "13440573848199669", "ec205736-edd7-4022-a9a3-b431fc000001", "[]", "", "", "", "", "", "0", "0", "1", "1", "0", "0"},
	{"8", "History", "@history", "", "chrome://history/?q={searchTerms}", "1", "", "13440573848199687", "0", "", "", "0", "0", "13440573848199687", "ec205736-edd7-4022-a9a3-b431fc000002", "[]", "", "", "", "", "", "0", "0", "1", "2", "0", "0"},
	{"9", "Tabs", "@tabs", "", "chrome://tabs/?q={searchTerms}", "1", "", "13440573848199689", "0", "", "", "0", "0", "13440573848199689", "ec205736-edd7-4022-a9a3-b431fc000003", "[]", "", "", "", "", "", "0", "0", "1", "3", "0", "0"},
	{"10", "Gemini", "@gemini", "", "https://gemini.google.com/app?q={searchTerms}", "1", "", "13440573848199691", "0", "", "", "0", "0", "13440573848199691", "ec205736-edd7-4022-a9a3-b431fc000004", "[]", "", "", "", "", "", "0", "0", "1", "4", "0", "0"},
	{"11", "Page", "@page", "", "chrome://page/?q={searchTerms}", "1", "", "13440573848199693", "0", "", "", "0", "0", "13440573848199693", "ec205736-edd7-4022-a9a3-b431fc000005", "[]", "", "", "", "", "", "0", "0", "1", "5", "0", "0"},
	{"12", "Google AI Mode", "@aimode", "", "https://www.google.com/search?sourceid=chrome&udm=50&aep=48&q={searchTerms}", "1", "", "13440573848199694", "0", "", "", "0", "0", "13440573848199694", "ec205736-edd7-4022-a9a3-b431fc000006", "[]", "", "", "", "", "", "0", "0", "1", "6", "0", "0"},
}

// webDataMeta are Web Data's meta rows other than the version rows.
var webDataMeta = [][2]string{
	{"Builtin Keyword Country", "21843"},
	{"Builtin Keyword Version", "215"},
	{"Is Prepopulated Engines Migration Enabled", "0"},
	{"Starter Pack Keyword Version", "13"},
}
