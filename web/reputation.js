// Destination reputation lookup. Pure ESM shared by the browser and Node.
// The map is a curated hint, not proof of ownership or behaviour.
// Curated destination reputation map: hostname suffix -> owner, purpose, source.
// Hand-maintained factual entries. Each source points to the vendor's own policy or docs.
// Matching and overlay rules live in web/reputation.js. Keep suffixes lowercase and unique.
export const REPUTATION = [
  { suffix: 'aaplimg.com', owner: 'Apple', purpose: 'cdn', source: 'https://www.apple.com/legal/privacy/' },
  { suffix: 'adguard-dns.io', owner: 'AdGuard', purpose: 'dns', source: 'https://adguard-dns.io/en/privacy.html' },
  { suffix: 'adjust.com', owner: 'Adjust', purpose: 'analytics', source: 'https://www.adjust.com/terms/privacy-policy/' },
  { suffix: 'adnxs.com', owner: 'Xandr', purpose: 'ads', source: 'https://www.xandr.com/privacy/platform-privacy-policy/' },
  { suffix: 'adsafeprotected.com', owner: 'Integral Ad Science', purpose: 'ads', source: 'https://integralads.com/privacy-policy/' },
  { suffix: 'adsrvr.org', owner: 'The Trade Desk', purpose: 'ads', source: 'https://www.thetradedesk.com/legal/privacy' },
  { suffix: 'akadns.net', owner: 'Akamai', purpose: 'dns', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'akamai.net', owner: 'Akamai', purpose: 'cdn', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'akamaiedge.net', owner: 'Akamai', purpose: 'cdn', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'akamaihd.net', owner: 'Akamai', purpose: 'cdn', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'akamaized.net', owner: 'Akamai', purpose: 'cdn', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'amazon-adsystem.com', owner: 'Amazon', purpose: 'ads', source: 'https://advertising.amazon.com/legal/privacy-notice' },
  { suffix: 'amazon.com', owner: 'Amazon', purpose: 'other', source: 'https://www.amazon.com/gp/help/customer/display.html?nodeId=GX7NJQ4ZB8MHFRNJ' },
  { suffix: 'amazonaws.com', owner: 'Amazon', purpose: 'cloud', source: 'https://aws.amazon.com/privacy/' },
  { suffix: 'amplitude.com', owner: 'Amplitude', purpose: 'analytics', source: 'https://amplitude.com/privacy' },
  { suffix: 'app-measurement.com', owner: 'Google', purpose: 'analytics', source: 'https://firebase.google.com/support/privacy' },
  { suffix: 'apple-dns.net', owner: 'Apple', purpose: 'dns', source: 'https://support.apple.com/en-us/102602' },
  { suffix: 'apple.com', owner: 'Apple', purpose: 'other', source: 'https://www.apple.com/legal/privacy/' },
  { suffix: 'applicationinsights.io', owner: 'Microsoft', purpose: 'telemetry', source: 'https://learn.microsoft.com/azure/azure-monitor/app/app-insights-overview' },
  { suffix: 'appsflyer.com', owner: 'AppsFlyer', purpose: 'analytics', source: 'https://www.appsflyer.com/legal/privacy-policy/' },
  { suffix: 'arlo.com', owner: 'Arlo', purpose: 'other', source: 'https://www.arlo.com/en-us/about/legal/privacy-policy.html' },
  { suffix: 'atlassian.net', owner: 'Atlassian', purpose: 'cloud', source: 'https://www.atlassian.com/legal/privacy-policy' },
  { suffix: 'automattic.com', owner: 'Automattic', purpose: 'cloud', source: 'https://automattic.com/privacy/' },
  { suffix: 'avm.de', owner: 'AVM', purpose: 'other', source: 'https://www.avm.de/en/privacy-policy/' },
  { suffix: 'backblaze.com', owner: 'Backblaze', purpose: 'backup', source: 'https://www.backblaze.com/company/privacy.html' },
  { suffix: 'backblazeb2.com', owner: 'Backblaze', purpose: 'backup', source: 'https://www.backblaze.com/company/privacy.html' },
  { suffix: 'bamgrid.com', owner: 'Disney', purpose: 'cloud', source: 'https://privacy.thewaltdisneycompany.com/en/' },
  { suffix: 'bitbucket.org', owner: 'Atlassian', purpose: 'cloud', source: 'https://www.atlassian.com/legal/privacy-policy' },
  { suffix: 'bose.com', owner: 'Bose', purpose: 'other', source: 'https://www.bose.com/en_us/privacy_policy.html' },
  { suffix: 'box.com', owner: 'Box', purpose: 'cloud', source: 'https://www.box.com/legal/privacypolicy' },
  { suffix: 'braze.com', owner: 'Braze', purpose: 'analytics', source: 'https://www.braze.com/company/legal/privacy' },
  { suffix: 'brother.com', owner: 'Brother', purpose: 'other', source: 'https://www.brother-usa.com/privacy-policy' },
  { suffix: 'bugsnag.com', owner: 'SmartBear', purpose: 'telemetry', source: 'https://smartbear.com/privacy/' },
  { suffix: 'canon.com', owner: 'Canon', purpose: 'other', source: 'https://www.usa.canon.com/about-us/privacy-policy' },
  { suffix: 'canonical.com', owner: 'Canonical', purpose: 'update', source: 'https://ubuntu.com/legal/data-privacy' },
  { suffix: 'casalemedia.com', owner: 'Index Exchange', purpose: 'ads', source: 'https://www.indexexchange.com/privacy/' },
  { suffix: 'cleanbrowsing.org', owner: 'CleanBrowsing', purpose: 'dns', source: 'https://cleanbrowsing.org/privacy/' },
  { suffix: 'cloudflare-dns.com', owner: 'Cloudflare', purpose: 'dns', source: 'https://developers.cloudflare.com/1.1.1.1/privacy/' },
  { suffix: 'cloudflare.com', owner: 'Cloudflare', purpose: 'cdn', source: 'https://www.cloudflare.com/privacypolicy/' },
  { suffix: 'cloudflarestorage.com', owner: 'Cloudflare', purpose: 'cloud', source: 'https://www.cloudflare.com/privacypolicy/' },
  { suffix: 'cloudfront.net', owner: 'Amazon', purpose: 'cdn', source: 'https://aws.amazon.com/privacy/' },
  { suffix: 'cloudinary.com', owner: 'Cloudinary', purpose: 'cdn', source: 'https://cloudinary.com/privacy' },
  { suffix: 'comodoca.com', owner: 'Sectigo', purpose: 'security', source: 'https://www.sectigo.com/privacy-policy' },
  { suffix: 'crashlytics.com', owner: 'Google', purpose: 'telemetry', source: 'https://firebase.google.com/support/privacy' },
  { suffix: 'crashplan.com', owner: 'CrashPlan', purpose: 'backup', source: 'https://www.crashplan.com/en-us/privacy/' },
  { suffix: 'criteo.com', owner: 'Criteo', purpose: 'ads', source: 'https://www.criteo.com/privacy/' },
  { suffix: 'criteo.net', owner: 'Criteo', purpose: 'ads', source: 'https://www.criteo.com/privacy/' },
  { suffix: 'customer.io', owner: 'Customer.io', purpose: 'analytics', source: 'https://customer.io/legal/privacy-policy/' },
  { suffix: 'datadoghq.com', owner: 'Datadog', purpose: 'telemetry', source: 'https://www.datadoghq.com/legal/privacy/' },
  { suffix: 'digitalocean.com', owner: 'DigitalOcean', purpose: 'cloud', source: 'https://www.digitalocean.com/legal/privacy-policy' },
  { suffix: 'digitaloceanspaces.com', owner: 'DigitalOcean', purpose: 'cloud', source: 'https://www.digitalocean.com/legal/privacy-policy' },
  { suffix: 'discord.com', owner: 'Discord', purpose: 'messaging', source: 'https://discord.com/privacy' },
  { suffix: 'discord.gg', owner: 'Discord', purpose: 'messaging', source: 'https://discord.com/privacy' },
  { suffix: 'discordapp.com', owner: 'Discord', purpose: 'messaging', source: 'https://discord.com/privacy' },
  { suffix: 'discordapp.net', owner: 'Discord', purpose: 'cdn', source: 'https://discord.com/privacy' },
  { suffix: 'disneyplus.com', owner: 'Disney', purpose: 'media', source: 'https://privacy.thewaltdisneycompany.com/en/' },
  { suffix: 'dlink.com', owner: 'D-Link', purpose: 'other', source: 'https://www.dlink.com/en/privacy' },
  { suffix: 'dns.google', owner: 'Google', purpose: 'dns', source: 'https://developers.google.com/speed/public-dns/docs/isp' },
  { suffix: 'doubleclick.net', owner: 'Google', purpose: 'ads', source: 'https://policies.google.com/technologies/ads' },
  { suffix: 'dropbox.com', owner: 'Dropbox', purpose: 'backup', source: 'https://www.dropbox.com/privacy' },
  { suffix: 'dropboxapi.com', owner: 'Dropbox', purpose: 'cloud', source: 'https://www.dropbox.com/privacy' },
  { suffix: 'dssott.com', owner: 'Disney', purpose: 'cdn', source: 'https://privacy.thewaltdisneycompany.com/en/' },
  { suffix: 'dynatrace.com', owner: 'Dynatrace', purpose: 'telemetry', source: 'https://www.dynatrace.com/company/trust-center/privacy/' },
  { suffix: 'edgesuite.net', owner: 'Akamai', purpose: 'cdn', source: 'https://www.akamai.com/legal/privacy-policy' },
  { suffix: 'eero.com', owner: 'Amazon', purpose: 'other', source: 'https://eero.com/legal/privacy' },
  { suffix: 'elastic.co', owner: 'Elastic', purpose: 'telemetry', source: 'https://www.elastic.co/legal/privacy-statement' },
  { suffix: 'entrust.net', owner: 'Entrust', purpose: 'security', source: 'https://www.entrust.com/legal-compliance/privacy-policy' },
  { suffix: 'epson.com', owner: 'Epson', purpose: 'other', source: 'https://epson.com/privacy-policy' },
  { suffix: 'eufy.com', owner: 'Anker', purpose: 'other', source: 'https://www.eufy.com/privacy-policy' },
  { suffix: 'expressvpn.com', owner: 'ExpressVPN', purpose: 'vpn', source: 'https://www.expressvpn.com/privacy-policy' },
  { suffix: 'facebook.com', owner: 'Meta', purpose: 'other', source: 'https://www.facebook.com/privacy/policy/' },
  { suffix: 'facebook.net', owner: 'Meta', purpose: 'ads', source: 'https://www.facebook.com/privacy/policy/' },
  { suffix: 'fastly.net', owner: 'Fastly', purpose: 'cdn', source: 'https://www.fastly.com/privacy/' },
  { suffix: 'fastlylb.net', owner: 'Fastly', purpose: 'cdn', source: 'https://www.fastly.com/privacy/' },
  { suffix: 'fbcdn.net', owner: 'Meta', purpose: 'cdn', source: 'https://www.facebook.com/privacy/policy/' },
  { suffix: 'firebaseio.com', owner: 'Google', purpose: 'cloud', source: 'https://firebase.google.com/support/privacy' },
  { suffix: 'firefox.com', owner: 'Mozilla', purpose: 'other', source: 'https://www.mozilla.org/en-US/privacy/firefox/' },
  { suffix: 'force.com', owner: 'Salesforce', purpose: 'cloud', source: 'https://www.salesforce.com/company/privacy/' },
  { suffix: 'freshworks.com', owner: 'Freshworks', purpose: 'other', source: 'https://www.freshworks.com/privacy/' },
  { suffix: 'fullstory.com', owner: 'FullStory', purpose: 'analytics', source: 'https://www.fullstory.com/legal/privacy-policy/' },
  { suffix: 'github.com', owner: 'GitHub', purpose: 'cloud', source: 'https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement' },
  { suffix: 'githubusercontent.com', owner: 'GitHub', purpose: 'cdn', source: 'https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement' },
  { suffix: 'gitlab.com', owner: 'GitLab', purpose: 'cloud', source: 'https://about.gitlab.com/privacy/' },
  { suffix: 'google-analytics.com', owner: 'Google', purpose: 'analytics', source: 'https://policies.google.com/privacy' },
  { suffix: 'google.com', owner: 'Google', purpose: 'other', source: 'https://policies.google.com/privacy' },
  { suffix: 'googleadservices.com', owner: 'Google', purpose: 'ads', source: 'https://policies.google.com/technologies/ads' },
  { suffix: 'googleapis.com', owner: 'Google', purpose: 'cloud', source: 'https://cloud.google.com/terms/cloud-privacy-notice' },
  { suffix: 'googlesyndication.com', owner: 'Google', purpose: 'ads', source: 'https://policies.google.com/technologies/ads' },
  { suffix: 'googletagmanager.com', owner: 'Google', purpose: 'analytics', source: 'https://policies.google.com/privacy' },
  { suffix: 'googlevideo.com', owner: 'Google', purpose: 'media', source: 'https://policies.google.com/privacy' },
  { suffix: 'grafana.com', owner: 'Grafana Labs', purpose: 'telemetry', source: 'https://grafana.com/legal/privacy-policy/' },
  { suffix: 'gravatar.com', owner: 'Automattic', purpose: 'cdn', source: 'https://automattic.com/privacy/' },
  { suffix: 'gstatic.com', owner: 'Google', purpose: 'cdn', source: 'https://policies.google.com/privacy' },
  { suffix: 'heap.io', owner: 'Heap', purpose: 'analytics', source: 'https://www.heap.io/privacy' },
  { suffix: 'heroku.com', owner: 'Salesforce', purpose: 'cloud', source: 'https://www.heroku.com/policy/privacy' },
  { suffix: 'herokuapp.com', owner: 'Salesforce', purpose: 'cloud', source: 'https://www.heroku.com/policy/privacy' },
  { suffix: 'honeycomb.io', owner: 'Honeycomb', purpose: 'telemetry', source: 'https://www.honeycomb.io/privacy' },
  { suffix: 'hotjar.com', owner: 'Hotjar', purpose: 'analytics', source: 'https://www.hotjar.com/legal/policies/privacy-policy/' },
  { suffix: 'hp.com', owner: 'HP', purpose: 'other', source: 'https://www.hp.com/us-en/privacy/privacy.html' },
  { suffix: 'hpconnected.com', owner: 'HP', purpose: 'cloud', source: 'https://www.hp.com/us-en/privacy/privacy.html' },
  { suffix: 'hs-analytics.net', owner: 'HubSpot', purpose: 'analytics', source: 'https://legal.hubspot.com/privacy-policy' },
  { suffix: 'huawei.com', owner: 'Huawei', purpose: 'other', source: 'https://www.huawei.com/en/privacy-policy' },
  { suffix: 'hubspot.com', owner: 'HubSpot', purpose: 'analytics', source: 'https://legal.hubspot.com/privacy-policy' },
  { suffix: 'hulu.com', owner: 'Disney', purpose: 'media', source: 'https://privacy.thewaltdisneycompany.com/en/' },
  { suffix: 'icloud.com', owner: 'Apple', purpose: 'cloud', source: 'https://www.apple.com/legal/privacy/' },
  { suffix: 'idrive.com', owner: 'IDrive', purpose: 'backup', source: 'https://www.idrive.com/privacy' },
  { suffix: 'imgix.net', owner: 'imgix', purpose: 'cdn', source: 'https://imgix.com/privacy' },
  { suffix: 'instagram.com', owner: 'Meta', purpose: 'media', source: 'https://privacycenter.instagram.com/policy' },
  { suffix: 'intercom.com', owner: 'Intercom', purpose: 'messaging', source: 'https://www.intercom.com/legal/privacy' },
  { suffix: 'intercomcdn.com', owner: 'Intercom', purpose: 'cdn', source: 'https://www.intercom.com/legal/privacy' },
  { suffix: 'itunes.com', owner: 'Apple', purpose: 'media', source: 'https://www.apple.com/legal/privacy/' },
  { suffix: 'klaviyo.com', owner: 'Klaviyo', purpose: 'analytics', source: 'https://www.klaviyo.com/legal/privacy' },
  { suffix: 'launchdarkly.com', owner: 'LaunchDarkly', purpose: 'other', source: 'https://launchdarkly.com/policies/privacy/' },
  { suffix: 'letsencrypt.org', owner: 'Internet Security Research Group', purpose: 'security', source: 'https://letsencrypt.org/privacy/' },
  { suffix: 'lg.com', owner: 'LG', purpose: 'other', source: 'https://www.lg.com/global/privacy' },
  { suffix: 'lge.com', owner: 'LG', purpose: 'other', source: 'https://www.lg.com/global/privacy' },
  { suffix: 'licdn.com', owner: 'Microsoft', purpose: 'cdn', source: 'https://www.linkedin.com/legal/privacy-policy' },
  { suffix: 'line.me', owner: 'LINE', purpose: 'messaging', source: 'https://line.me/en/terms/policy/' },
  { suffix: 'linkedin.com', owner: 'Microsoft', purpose: 'media', source: 'https://www.linkedin.com/legal/privacy-policy' },
  { suffix: 'linksys.com', owner: 'Linksys', purpose: 'other', source: 'https://www.linksys.com/privacy/' },
  { suffix: 'linode.com', owner: 'Akamai', purpose: 'cloud', source: 'https://www.linode.com/legal-privacy/' },
  { suffix: 'live.com', owner: 'Microsoft', purpose: 'other', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'logrocket.com', owner: 'LogRocket', purpose: 'analytics', source: 'https://logrocket.com/privacy/' },
  { suffix: 'mailchimp.com', owner: 'Intuit', purpose: 'ads', source: 'https://mailchimp.com/legal/privacy/' },
  { suffix: 'matomo.org', owner: 'Matomo', purpose: 'analytics', source: 'https://matomo.org/privacy-policy/' },
  { suffix: 'mi.com', owner: 'Xiaomi', purpose: 'other', source: 'https://www.mi.com/global/about/privacy/' },
  { suffix: 'microsoft.com', owner: 'Microsoft', purpose: 'other', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'microsoftonline.com', owner: 'Microsoft', purpose: 'cloud', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'mixpanel.com', owner: 'Mixpanel', purpose: 'analytics', source: 'https://mixpanel.com/legal/privacy-policy/' },
  { suffix: 'moatads.com', owner: 'Oracle', purpose: 'ads', source: 'https://www.oracle.com/legal/privacy/' },
  { suffix: 'motorola.com', owner: 'Motorola', purpose: 'other', source: 'https://www.motorola.com/us/legal/privacy-policy' },
  { suffix: 'mozaws.net', owner: 'Mozilla', purpose: 'cloud', source: 'https://www.mozilla.org/en-US/privacy/' },
  { suffix: 'mozilla.net', owner: 'Mozilla', purpose: 'telemetry', source: 'https://www.mozilla.org/en-US/privacy/firefox/' },
  { suffix: 'mozilla.org', owner: 'Mozilla', purpose: 'other', source: 'https://www.mozilla.org/en-US/privacy/websites/' },
  { suffix: 'msftconnecttest.com', owner: 'Microsoft', purpose: 'other', source: 'https://support.microsoft.com/windows' },
  { suffix: 'msn.com', owner: 'Microsoft', purpose: 'media', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'mullvad.net', owner: 'Mullvad', purpose: 'vpn', source: 'https://mullvad.net/en/help/privacy-policy/' },
  { suffix: 'mux.com', owner: 'Mux', purpose: 'media', source: 'https://www.mux.com/privacy' },
  { suffix: 'mzstatic.com', owner: 'Apple', purpose: 'cdn', source: 'https://www.apple.com/legal/privacy/' },
  { suffix: 'nest.com', owner: 'Google', purpose: 'other', source: 'https://policies.google.com/privacy' },
  { suffix: 'netflix.com', owner: 'Netflix', purpose: 'media', source: 'https://help.netflix.com/legal/privacy' },
  { suffix: 'netgear.com', owner: 'NETGEAR', purpose: 'other', source: 'https://www.netgear.com/about/privacy-policy/' },
  { suffix: 'netlify.app', owner: 'Netlify', purpose: 'cloud', source: 'https://www.netlify.com/privacy/' },
  { suffix: 'newrelic.com', owner: 'New Relic', purpose: 'telemetry', source: 'https://newrelic.com/termsandconditions/privacy' },
  { suffix: 'nextdns.io', owner: 'NextDNS', purpose: 'dns', source: 'https://nextdns.io/privacy' },
  { suffix: 'nflximg.net', owner: 'Netflix', purpose: 'cdn', source: 'https://help.netflix.com/legal/privacy' },
  { suffix: 'nflxvideo.net', owner: 'Netflix', purpose: 'cdn', source: 'https://help.netflix.com/legal/privacy' },
  { suffix: 'nordcdn.com', owner: 'Nord Security', purpose: 'cdn', source: 'https://my.nordaccount.com/legal/privacy-policy/' },
  { suffix: 'nordvpn.com', owner: 'Nord Security', purpose: 'vpn', source: 'https://my.nordaccount.com/legal/privacy-policy/' },
  { suffix: 'ntp.org', owner: 'NTP', purpose: 'time', source: 'https://www.ntp.org/' },
  { suffix: 'ntp.ubuntu.com', owner: 'Canonical', purpose: 'time', source: 'https://ubuntu.com/legal/data-privacy' },
  { suffix: 'office.com', owner: 'Microsoft', purpose: 'cloud', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'office365.com', owner: 'Microsoft', purpose: 'cloud', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'onedrive.com', owner: 'Microsoft', purpose: 'backup', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'oneplus.com', owner: 'OnePlus', purpose: 'other', source: 'https://www.oneplus.com/global/legal/privacy-policy' },
  { suffix: 'onesignal.com', owner: 'OneSignal', purpose: 'messaging', source: 'https://onesignal.com/privacy_policy' },
  { suffix: 'opendns.com', owner: 'Cisco', purpose: 'dns', source: 'https://www.opendns.com/privacy-policy/' },
  { suffix: 'openvpn.net', owner: 'OpenVPN', purpose: 'vpn', source: 'https://openvpn.net/privacy-policy/' },
  { suffix: 'openx.net', owner: 'OpenX', purpose: 'ads', source: 'https://www.openx.com/legal/privacy-policy/' },
  { suffix: 'oppo.com', owner: 'OPPO', purpose: 'other', source: 'https://www.oppo.com/en/privacy/' },
  { suffix: 'optimizely.com', owner: 'Optimizely', purpose: 'analytics', source: 'https://www.optimizely.com/privacy/' },
  { suffix: 'outbrain.com', owner: 'Outbrain', purpose: 'ads', source: 'https://www.outbrain.com/legal/privacy' },
  { suffix: 'pages.dev', owner: 'Cloudflare', purpose: 'cloud', source: 'https://www.cloudflare.com/privacypolicy/' },
  { suffix: 'paypal.com', owner: 'PayPal', purpose: 'other', source: 'https://www.paypal.com/us/legalhub/privacy-full' },
  { suffix: 'pinimg.com', owner: 'Pinterest', purpose: 'cdn', source: 'https://policy.pinterest.com/en/privacy-policy' },
  { suffix: 'pinterest.com', owner: 'Pinterest', purpose: 'media', source: 'https://policy.pinterest.com/en/privacy-policy' },
  { suffix: 'pki.goog', owner: 'Google', purpose: 'security', source: 'https://pki.goog/' },
  { suffix: 'plausible.io', owner: 'Plausible', purpose: 'analytics', source: 'https://plausible.io/privacy' },
  { suffix: 'pool.ntp.org', owner: 'NTP Pool Project', purpose: 'time', source: 'https://www.ntppool.org/en/' },
  { suffix: 'posthog.com', owner: 'PostHog', purpose: 'analytics', source: 'https://posthog.com/privacy' },
  { suffix: 'proton.me', owner: 'Proton', purpose: 'messaging', source: 'https://proton.me/legal/privacy' },
  { suffix: 'protonmail.com', owner: 'Proton', purpose: 'messaging', source: 'https://proton.me/legal/privacy' },
  { suffix: 'protonvpn.com', owner: 'Proton', purpose: 'vpn', source: 'https://protonvpn.com/privacy-policy' },
  { suffix: 'qnap.com', owner: 'QNAP', purpose: 'backup', source: 'https://www.qnap.com/en/privacy-policy' },
  { suffix: 'quad9.net', owner: 'Quad9', purpose: 'dns', source: 'https://www.quad9.net/privacy/policy/' },
  { suffix: 'quantserve.com', owner: 'Quantcast', purpose: 'analytics', source: 'https://www.quantcast.com/privacy/' },
  { suffix: 'reddit.com', owner: 'Reddit', purpose: 'media', source: 'https://www.reddit.com/policies/privacy-policy' },
  { suffix: 'redhat.com', owner: 'Red Hat', purpose: 'update', source: 'https://www.redhat.com/en/about/privacy-policy' },
  { suffix: 'ring.com', owner: 'Amazon', purpose: 'other', source: 'https://ring.com/privacy-notice' },
  { suffix: 'roku.com', owner: 'Roku', purpose: 'media', source: 'https://docs.roku.com/published/userprivacypolicy/en/us' },
  { suffix: 'rollbar.com', owner: 'Rollbar', purpose: 'telemetry', source: 'https://rollbar.com/privacy/' },
  { suffix: 'salesforce.com', owner: 'Salesforce', purpose: 'cloud', source: 'https://www.salesforce.com/company/privacy/' },
  { suffix: 'samsung.com', owner: 'Samsung', purpose: 'other', source: 'https://www.samsung.com/us/privacy/' },
  { suffix: 'scdn.co', owner: 'Spotify', purpose: 'cdn', source: 'https://www.spotify.com/legal/privacy-policy/' },
  { suffix: 'sectigo.com', owner: 'Sectigo', purpose: 'security', source: 'https://www.sectigo.com/privacy-policy' },
  { suffix: 'segment.com', owner: 'Twilio', purpose: 'analytics', source: 'https://www.twilio.com/en-us/legal/privacy' },
  { suffix: 'segment.io', owner: 'Twilio', purpose: 'analytics', source: 'https://www.twilio.com/en-us/legal/privacy' },
  { suffix: 'sendgrid.com', owner: 'Twilio', purpose: 'messaging', source: 'https://www.twilio.com/en-us/legal/privacy' },
  { suffix: 'sendgrid.net', owner: 'Twilio', purpose: 'messaging', source: 'https://www.twilio.com/en-us/legal/privacy' },
  { suffix: 'sentry.io', owner: 'Functional Software', purpose: 'telemetry', source: 'https://sentry.io/privacy/' },
  { suffix: 'sharepoint.com', owner: 'Microsoft', purpose: 'cloud', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'shopify.com', owner: 'Shopify', purpose: 'cloud', source: 'https://www.shopify.com/legal/privacy' },
  { suffix: 'shopifycdn.com', owner: 'Shopify', purpose: 'cdn', source: 'https://www.shopify.com/legal/privacy' },
  { suffix: 'signal.org', owner: 'Signal', purpose: 'messaging', source: 'https://signal.org/legal/' },
  { suffix: 'skype.com', owner: 'Microsoft', purpose: 'messaging', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'slack-edge.com', owner: 'Salesforce', purpose: 'cdn', source: 'https://slack.com/privacy-policy' },
  { suffix: 'slack.com', owner: 'Salesforce', purpose: 'messaging', source: 'https://slack.com/privacy-policy' },
  { suffix: 'snapcraft.io', owner: 'Canonical', purpose: 'update', source: 'https://ubuntu.com/legal/data-privacy' },
  { suffix: 'sonos.com', owner: 'Sonos', purpose: 'other', source: 'https://www.sonos.com/en-us/legal/privacy' },
  { suffix: 'sony.com', owner: 'Sony', purpose: 'other', source: 'https://www.sony.com/en/ppsn' },
  { suffix: 'soundcloud.com', owner: 'SoundCloud', purpose: 'media', source: 'https://soundcloud.com/pages/privacy' },
  { suffix: 'splunk.com', owner: 'Cisco', purpose: 'telemetry', source: 'https://www.splunk.com/en_us/legal/privacy/privacy-policy.html' },
  { suffix: 'spotify.com', owner: 'Spotify', purpose: 'media', source: 'https://www.spotify.com/legal/privacy-policy/' },
  { suffix: 'squarespace.com', owner: 'Squarespace', purpose: 'cloud', source: 'https://www.squarespace.com/privacy' },
  { suffix: 'statsig.com', owner: 'Statsig', purpose: 'analytics', source: 'https://www.statsig.com/privacy' },
  { suffix: 'stripe.com', owner: 'Stripe', purpose: 'other', source: 'https://stripe.com/privacy' },
  { suffix: 'surfshark.com', owner: 'Surfshark', purpose: 'vpn', source: 'https://surfshark.com/privacy-policy' },
  { suffix: 'sync.com', owner: 'Sync', purpose: 'backup', source: 'https://www.sync.com/privacy/' },
  { suffix: 'synology.com', owner: 'Synology', purpose: 'backup', source: 'https://www.synology.com/en-global/company/legal/privacy' },
  { suffix: 'synology.me', owner: 'Synology', purpose: 'other', source: 'https://www.synology.com/en-global/company/legal/privacy' },
  { suffix: 't.me', owner: 'Telegram', purpose: 'messaging', source: 'https://telegram.org/privacy' },
  { suffix: 'taboola.com', owner: 'Taboola', purpose: 'ads', source: 'https://www.taboola.com/privacy-policy' },
  { suffix: 'tailscale.com', owner: 'Tailscale', purpose: 'vpn', source: 'https://tailscale.com/privacy-policy' },
  { suffix: 'tailscale.io', owner: 'Tailscale', purpose: 'vpn', source: 'https://tailscale.com/privacy-policy' },
  { suffix: 'telegram.org', owner: 'Telegram', purpose: 'messaging', source: 'https://telegram.org/privacy' },
  { suffix: 'telesco.pe', owner: 'Telegram', purpose: 'cdn', source: 'https://telegram.org/privacy' },
  { suffix: 'tiktok.com', owner: 'ByteDance', purpose: 'media', source: 'https://www.tiktok.com/legal/page/global/privacy-policy/en' },
  { suffix: 'time.apple.com', owner: 'Apple', purpose: 'time', source: 'https://support.apple.com/guide/mac-help/set-the-date-and-time-mchl4af65d1a/mac' },
  { suffix: 'time.cloudflare.com', owner: 'Cloudflare', purpose: 'time', source: 'https://developers.cloudflare.com/time-services/ntp/' },
  { suffix: 'time.google.com', owner: 'Google', purpose: 'time', source: 'https://developers.google.com/time' },
  { suffix: 'time.nist.gov', owner: 'NIST', purpose: 'time', source: 'https://www.nist.gov/pml/time-and-frequency-division/time-services' },
  { suffix: 'time.windows.com', owner: 'Microsoft', purpose: 'time', source: 'https://learn.microsoft.com/windows-server/networking/windows-time-service/how-the-windows-time-service-works' },
  { suffix: 'tivo.com', owner: 'TiVo', purpose: 'media', source: 'https://www.tivo.com/legal/privacy' },
  { suffix: 'tp-link.com', owner: 'TP-Link', purpose: 'other', source: 'https://www.tp-link.com/us/privacy/' },
  { suffix: 'ttvnw.net', owner: 'Amazon', purpose: 'cdn', source: 'https://www.twitch.tv/p/legal/privacy-policy/' },
  { suffix: 'tumblr.com', owner: 'Automattic', purpose: 'media', source: 'https://www.tumblr.com/privacy' },
  { suffix: 'twimg.com', owner: 'X Corp.', purpose: 'cdn', source: 'https://x.com/en/privacy' },
  { suffix: 'twitch.tv', owner: 'Amazon', purpose: 'media', source: 'https://www.twitch.tv/p/legal/privacy-policy/' },
  { suffix: 'twitter.com', owner: 'X Corp.', purpose: 'media', source: 'https://x.com/en/privacy' },
  { suffix: 'ubiquiti.com', owner: 'Ubiquiti', purpose: 'other', source: 'https://www.ui.com/legal/privacypolicy/' },
  { suffix: 'ubuntu.com', owner: 'Canonical', purpose: 'other', source: 'https://ubuntu.com/legal/data-privacy' },
  { suffix: 'ui.com', owner: 'Ubiquiti', purpose: 'other', source: 'https://www.ui.com/legal/privacypolicy/' },
  { suffix: 'umbrella.com', owner: 'Cisco', purpose: 'security', source: 'https://www.opendns.com/privacy-policy/' },
  { suffix: 'usefathom.com', owner: 'Fathom', purpose: 'analytics', source: 'https://usefathom.com/privacy' },
  { suffix: 'usertrust.com', owner: 'Sectigo', purpose: 'security', source: 'https://www.sectigo.com/privacy-policy' },
  { suffix: 'vercel.app', owner: 'Vercel', purpose: 'cloud', source: 'https://vercel.com/legal/privacy-policy' },
  { suffix: 'vimeo.com', owner: 'Vimeo', purpose: 'media', source: 'https://vimeo.com/privacy' },
  { suffix: 'vivo.com', owner: 'vivo', purpose: 'other', source: 'https://www.vivo.com/en/privacy' },
  { suffix: 'vizio.com', owner: 'Vizio', purpose: 'telemetry', source: 'https://www.vizio.com/en/terms/privacy-policy' },
  { suffix: 'vultr.com', owner: 'Vultr', purpose: 'cloud', source: 'https://www.vultr.com/legal/privacy/' },
  { suffix: 'whatsapp.com', owner: 'Meta', purpose: 'messaging', source: 'https://www.whatsapp.com/legal/privacy-policy' },
  { suffix: 'whatsapp.net', owner: 'Meta', purpose: 'messaging', source: 'https://www.whatsapp.com/legal/privacy-policy' },
  { suffix: 'wikimedia.org', owner: 'Wikimedia Foundation', purpose: 'other', source: 'https://foundation.wikimedia.org/wiki/Policy:Privacy_policy' },
  { suffix: 'wikipedia.org', owner: 'Wikimedia Foundation', purpose: 'other', source: 'https://foundation.wikimedia.org/wiki/Policy:Privacy_policy' },
  { suffix: 'windowsupdate.com', owner: 'Microsoft', purpose: 'update', source: 'https://support.microsoft.com/windows' },
  { suffix: 'wix.com', owner: 'Wix', purpose: 'cloud', source: 'https://www.wix.com/about/privacy' },
  { suffix: 'wordpress.com', owner: 'Automattic', purpose: 'cloud', source: 'https://automattic.com/privacy/' },
  { suffix: 'workers.dev', owner: 'Cloudflare', purpose: 'cloud', source: 'https://www.cloudflare.com/privacypolicy/' },
  { suffix: 'wp.com', owner: 'Automattic', purpose: 'cdn', source: 'https://automattic.com/privacy/' },
  { suffix: 'x.com', owner: 'X Corp.', purpose: 'media', source: 'https://x.com/en/privacy' },
  { suffix: 'xboxlive.com', owner: 'Microsoft', purpose: 'other', source: 'https://privacy.microsoft.com/privacystatement' },
  { suffix: 'xiaomi.com', owner: 'Xiaomi', purpose: 'other', source: 'https://www.mi.com/global/about/privacy/' },
  { suffix: 'youtube.com', owner: 'Google', purpose: 'media', source: 'https://policies.google.com/privacy' },
  { suffix: 'ytimg.com', owner: 'Google', purpose: 'cdn', source: 'https://policies.google.com/privacy' },
  { suffix: 'zendesk.com', owner: 'Zendesk', purpose: 'other', source: 'https://www.zendesk.com/privacy/' },
  { suffix: 'zoom.us', owner: 'Zoom', purpose: 'messaging', source: 'https://explore.zoom.us/en/privacy/' },
];

export const PURPOSES = [
  'telemetry',
  'analytics',
  'ads',
  'update',
  'time',
  'dns',
  'cdn',
  'backup',
  'cloud',
  'security',
  'media',
  'messaging',
  'vpn',
  'other',
];

const purposes = new Set(PURPOSES);
const suffixShape =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const sources = (value) => {
  if (typeof value !== 'string' || !value.trim()) return false;
  try {
    const url = new URL(value.trim());
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
};

function normalise(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  const { suffix, owner, purpose, source } = entry;
  if (typeof suffix !== 'string' || typeof owner !== 'string' || typeof purpose !== 'string') return null;
  const host = suffix.trim().toLowerCase();
  const name = owner.trim();
  const kind = purpose.trim();
  if (!suffixShape.test(host) || host.length > 260) return null;
  if (!name || name.length > 120) return null;
  if (!purposes.has(kind)) return null;
  if (!sources(source)) return null;
  return { suffix: host, owner: name, purpose: kind, source: source.trim() };
}

// Validate a list of entries, dropping anything malformed and any duplicate suffix.
// `limit` caps how many valid entries are returned (used for the private overlay).
export function validateEntries(entries, limit = 1000) {
  const out = [],
    seen = new Set();
  if (!Array.isArray(entries)) return out;
  const max = Number.isInteger(limit) && limit > 0 ? limit : 1000;
  for (const raw of entries) {
    if (out.length >= max) break;
    const entry = normalise(raw);
    if (!entry || seen.has(entry.suffix)) continue;
    seen.add(entry.suffix);
    out.push(entry);
  }
  return out;
}

const seed = validateEntries(REPUTATION, REPUTATION.length);
const seedMap = new Map(seed.map((entry) => [entry.suffix, entry]));

// Validated overlays are cached per array identity: the dashboard calls lookup() for every
// rendered row and detail on each poll with the same overlay array.
const overlays = new WeakMap();
function overlayMap(extra) {
  if (!Array.isArray(extra) || extra.length === 0) return null;
  let map = overlays.get(extra);
  if (!map) {
    map = new Map(validateEntries(extra).map((entry) => [entry.suffix, entry]));
    overlays.set(extra, map);
  }
  return map;
}

function hostName(value) {
  if (typeof value !== 'string') return '';
  let host = value.trim().toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.length > 260 || host.includes(':') || host.includes('/')) return '';
  if (!host.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return '';
  return suffixShape.test(host) ? host : '';
}

export function lookup(host, extra = []) {
  try {
    const name = hostName(host);
    if (!name) return null;
    const overlay = overlayMap(extra);
    const labels = name.split('.');
    // Longest suffix first; on the same suffix the overlay beats the seed.
    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join('.');
      const hit = (overlay && overlay.get(candidate)) || seedMap.get(candidate);
      if (hit) return { ...hit };
    }
    return null;
  } catch {
    return null;
  }
}

// Public routing information is kept separate from hostname reputation. This
// code does no DNS lookups and the directory contains no observed addresses.
export function addressValue(text) {
  if (typeof text !== 'string' || text.length > 47) return null;
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) {
    const parts = text.split('.');
    if (parts.some((n) => +n > 255 || String(+n) !== n)) return null;
    return { version: 4, value: parts.reduce((v, n) => v * 256n + BigInt(n), 0n) };
  }
  if (!text.includes(':')) return null;
  const raw = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text;
  if (!/^[\da-f:.]+$/i.test(raw)) return null;
  let v6;
  try {
    v6 = new URL('http://[' + raw + ']/').hostname.slice(1, -1);
  } catch {
    return null;
  }
  const [head, tail] = v6.split('::');
  const left = head ? head.split(':') : [],
    right = tail ? tail.split(':') : [];
  const words = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  const value = words.reduce((v, n) => (v << 16n) | BigInt('0x' + n), 0n);
  if (value >> 32n === 65535n) return { version: 4, value: value & 0xffffffffn };
  return { version: 6, value };
}

function formatAddress(value, version) {
  if (version === 4) return [24, 16, 8, 0].map((n) => Number((value >> BigInt(n)) & 255n)).join('.');
  const hex = value.toString(16).padStart(32, '0').match(/.{4}/g).join(':');
  return new URL('http://[' + hex + ']/').hostname.slice(1, -1);
}

const reserved = [
  ['0.0.0.0/8', 'This network'],
  ['10.0.0.0/8', 'Private network'],
  ['100.64.0.0/10', 'Shared address space'],
  ['127.0.0.0/8', 'Loopback'],
  ['169.254.0.0/16', 'Link-local'],
  ['172.16.0.0/12', 'Private network'],
  ['192.0.2.0/24', 'Documentation'],
  ['192.168.0.0/16', 'Private network'],
  ['198.18.0.0/15', 'Benchmarking'],
  ['198.51.100.0/24', 'Documentation'],
  ['203.0.113.0/24', 'Documentation'],
  ['224.0.0.0/4', 'Multicast'],
  ['240.0.0.0/4', 'Reserved'],
  ['::/128', 'Unspecified'],
  ['::1/128', 'Loopback'],
  ['2001:db8::/32', 'Documentation'],
  ['3fff::/20', 'Documentation'],
  ['fc00::/7', 'Private network'],
  ['fe80::/10', 'Link-local'],
  ['ff00::/8', 'Multicast'],
];
const bits = (version) => (version === 4 ? 32 : 128);

// Index the provider-published ranges by prefix length. Preserve overlapping
// service labels, since a cloud IP can appear in more than one service list.
function prefixIndex(entries) {
  const tables = { 4: new Map(), 6: new Map() };
  for (const [cidr, ...tags] of entries) {
    const [text, length] = cidr.split('/');
    const { version, value } = addressValue(text);
    const shift = BigInt(bits(version) - Number(length));
    const table = tables[version];
    if (!table.has(shift)) table.set(shift, new Map());
    const bucket = table.get(shift),
      k = value >> shift;
    if (!bucket.has(k)) bucket.set(k, []);
    bucket.get(k).push({ cidr, tags });
  }
  return ({ version, value }) => {
    const hits = [];
    for (const [shift, bucket] of tables[version]) {
      const list = bucket.get(value >> shift);
      if (list) hits.push(...list);
    }
    return hits.sort((a, b) => Number(b.cidr.split('/')[1]) - Number(a.cidr.split('/')[1]));
  };
}
const special = prefixIndex(reserved);
const regions =
  typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;

export function basicAddress(text) {
  const addr = addressValue(text);
  if (!addr) return null;
  const hit = special(addr)[0];
  return {
    ip: formatAddress(addr.value, addr.version),
    version: addr.version,
    ...(hit ? { special: hit.tags[0], range: hit.cidr } : {}),
  };
}

function rangeIndex(view, offset, length, version) {
  const width = bits(version) / 8,
    step = width + 4,
    count = length / step;
  if (!Number.isInteger(count) || !count) throw Error('Invalid network table');
  const start = (i) => offset + i * step;
  const read = (i) =>
    version === 4
      ? BigInt(view.getUint32(start(i)))
      : (view.getBigUint64(start(i)) << 64n) | view.getBigUint64(start(i) + 8);
  return (value) => {
    let lo = 0,
      hi = count;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (read(mid) <= value) lo = mid + 1;
      else hi = mid;
    }
    if (!lo) return null;
    const owner = view.getUint32(start(lo - 1) + width);
    if (!owner) return null;
    const first = read(lo - 1),
      end = lo === count ? 1n << BigInt(bits(version)) : read(lo);
    const size = end - first;
    const range =
      (size & (size - 1n)) === 0n && first % size === 0n
        ? formatAddress(first, version) + '/' + (bits(version) - size.toString(2).length + 1)
        : formatAddress(first, version) + ' – ' + formatAddress(end - 1n, version);
    return { owner, range };
  };
}

export async function networkDirectory(encoded) {
  const bytes = Uint8Array.fromBase64
    ? Uint8Array.fromBase64(encoded)
    : Uint8Array.from(atob(encoded), (s) => s.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const data = await new Response(stream).arrayBuffer();
  const view = new DataView(data);
  const v4 = view.getUint32(0),
    v6 = view.getUint32(4);
  const tables = { 4: rangeIndex(view, 8, v4, 4), 6: rangeIndex(view, 8 + v4, v6, 6) };
  const { owners, cloud, dates, drop, asns = [] } = JSON.parse(
    new TextDecoder().decode(new Uint8Array(data, 8 + v4 + v6)),
  );
  const blockedAS = new Set(asns);
  const provider = prefixIndex(cloud),
    advisory = prefixIndex(drop);
  function resolve(text) {
    const profile = basicAddress(text);
    if (!profile || profile.special) return profile;
    const address = addressValue(text);
    profile.dropRange = advisory(address)[0]?.cidr ?? null;
    profile.dropDate = dates['drop' + address.version];
    profile.networkDate = dates['v' + address.version];
    const found = tables[address.version](address.value);
    if (found) {
      const [asn, cc, description] = owners[found.owner];
      profile.dropASDate = dates.dropAS;
      profile.dropAS = blockedAS.has(asn);
      const name = description.split(' - ').slice(1).join(' - ') || description;
      const country = /^[A-Z]{2}$/.test(cc) ? (regions?.of(cc) ?? cc) : '';
      Object.assign(profile, { asn, operator: name, country, cc, description, range: found.range });
    }
    const hits = provider(address);
    if (hits.length) {
      const {
        cidr,
        tags: [vendor, region],
      } = hits[0];
      const services = [
        ...new Set(
          hits
            .filter((h) => h.tags[0] === vendor && h.tags[1] === region)
            .map((h) => h.tags[2])
            .filter((s) => s && s !== 'AMAZON'),
        ),
      ];
      profile.cloud = { vendor, region, services, cidr, date: vendor === 'AWS' ? dates.aws : dates.gcp };
    }
    return profile;
  }
  return { resolve, dates };
}

// Aggregate only observed records. A hostname may refer to multiple addresses.
// Keep the original IP when provided, and never invent a hostname to fill gaps.
export function networkActivity(flows, resolve) {
  const byIP = new Map(),
    byAS = new Map(),
    byPair = new Map();
  let observed = 0,
    unknown = 0;
  for (const f of flows) {
    const addr = f.ip || f.host;
    let item = byIP.get(addr);
    if (!item) {
      const profile = resolve(addr);
      if (!profile) continue;
      item = {
        profile,
        devices: new Set(),
        hosts: new Set(),
        bytes: null,
        missing: false,
        first: f.ts,
        last: f.ts,
        records: 0,
      };
      byIP.set(addr, item);
    }
    const p = item.profile;
    item.devices.add(f.device);
    if (f.ip && f.host !== f.ip) item.hosts.add(f.host);
    item.records++;
    item.first = Math.min(item.first, f.ts);
    item.last = Math.max(item.last, f.ts);
    if (f.bytes == null) item.missing = true;
    else item.bytes += f.bytes;
    const k = JSON.stringify([f.device, f.host]);
    if (!byPair.has(k)) byPair.set(k, new Set());
    byPair.get(k).add(item);
    observed++;
    if (!p.asn) {
      unknown++;
      continue;
    }
    if (!byAS.has(p.asn))
      byAS.set(p.asn, { profile: p, ips: new Set(), devices: new Set(), bytes: null, missing: false });
    const net = byAS.get(p.asn);
    net.ips.add(p.ip);
    net.devices.add(f.device);
    if (f.bytes == null) net.missing = true;
    else net.bytes += f.bytes;
  }
  return { byIP, byAS, byPair, observed, unknown };
}

export function advisoryStatus(profile, now = Date.now()) {
  if (!profile?.dropDate) return 'Unavailable';
  const age = now - Date.parse(profile.dropDate);
  if (!Number.isFinite(age) || age < 0 || age > 72 * 3600000) return 'Outdated';
  return profile.dropRange ? 'Listed' : 'No match';
}

export function activitySummary(events, deviceTotal) {
  let peak = null,
    total = null,
    measured = 0;
  const minutes = new Set(),
    protocols = new Set();
  for (const e of events) {
    minutes.add(Math.floor(e.ts / 60000));
    if (e.proto || e.port) protocols.add([e.proto, e.port].filter(Boolean).join(' / '));
    if (e.bytes == null) continue;
    measured++;
    peak = Math.max(peak ?? 0, e.bytes);
    total += e.bytes;
  }
  return {
    minutes: minutes.size,
    peak,
    total,
    measured,
    share: deviceTotal > 0 && total != null ? total / deviceTotal : null,
    protocols: [...protocols],
  };
}

// Per-device evidence only. Never infer a port from a hostname or bytes from a gateway sample.
export function threatScan(flows, resolve, now = Date.now()) {
  const findings = new Map(),
    mail = new Map(),
    addresses = new Set(),
    checked = new Set(),
    operators = new Set();
  let portRecords = 0;
  function flag(flow, evidence) {
    const key = JSON.stringify([flow.device, flow.host]);
    if (!findings.has(key)) findings.set(key, { device: flow.device, host: flow.host, evidence: new Set() });
    findings.get(key).evidence.add(evidence);
  }
  for (const f of flows) {
    const p = resolve(f.ip || f.host);
    if (p && !p.special) {
      addresses.add(p.ip);
      const status = advisoryStatus(p, now);
      if (['Listed', 'No match'].includes(status)) checked.add(p.ip);
      if (status === 'Listed') flag(f, 'Spamhaus DROP · ' + p.ip + ' in ' + p.dropRange);
      const asStatus = advisoryStatus({ dropDate: p.dropASDate, dropRange: p.dropAS }, now);
      if (p.asn && ['Listed', 'No match'].includes(asStatus)) operators.add(p.asn);
      if (p.asn && asStatus === 'Listed') flag(f, 'Spamhaus ASN-DROP · ' + p.ip + ' on AS' + p.asn);
    }
    if (f.mailChecked || (f.port && f.proto)) portRecords++;
    if (!f.port) continue;
    if (Number(f.port) !== 25 || !/^(tcp|6)$/i.test(String(f.proto)) || p?.special) continue;
    if (!mail.has(f.device)) mail.set(f.device, new Map());
    mail.get(f.device).set(p?.ip || f.host, f);
  }
  for (const destinations of mail.values()) {
    for (const flow of destinations.values())
      flag(
        flow,
        destinations.size >= 5
          ? 'Possible bulk mail · TCP port 25 to ' + destinations.size + ' destinations'
          : 'Direct mail traffic · TCP port 25',
      );
  }
  return {
    findings: [...findings.values()],
    addresses: addresses.size,
    checked: checked.size,
    operators: operators.size,
    portRecords,
  };
}
