"""Genera privacidad-lite/rules.json a partir de listas por categoría.
Editar las listas y ejecutar:  python build_rules_privacidad.py
"""
import json, os

# Plataformas donde SÍ debe funcionar su propio seguimiento (paneles de anuncios, y YouTube,
# que detecta bloqueadores cuando faltan las peticiones que espera).
EXCLUDED_INITIATORS = [
    "facebook.com", "instagram.com", "whatsapp.com", "meta.com",
    "google.com", "youtube.com", "youtube-nocookie.com",
    "tiktok.com", "linkedin.com", "twitter.com", "x.com",
]

TYPES = ["script", "xmlhttprequest", "image", "ping", "sub_frame", "other",
         "stylesheet", "font", "media", "websocket"]

CATEGORIES = {
    "google_ads_analytics": """
        doubleclick.net googlesyndication.com googleadservices.com googletagservices.com
        adservice.google.com 2mdn.net googleoptimize.com app-measurement.com
        google-analytics.com analytics.google.com googletagmanager.com
    """,
    "social_pixels": """
        analytics.tiktok.com ads.tiktok.com business-api.tiktok.com
        ads-twitter.com static.ads-twitter.com analytics.twitter.com ads-api.twitter.com
        sc-static.net tr.snapchat.com
        snap.licdn.com px.ads.linkedin.com dc.ads.linkedin.com ads.linkedin.com
        ct.pinterest.com log.pinterest.com trk.pinterest.com analytics.pinterest.com
        events.redditmedia.com alb.reddit.com pixel-config.reddit.com q.quora.com
        bat.bing.com clarity.ms ads.yahoo.com analytics.yahoo.com
    """,
    "session_replay": """
        hotjar.com hotjar.io fullstory.com mouseflow.com crazyegg.com
        luckyorange.com luckyorange.net smartlook.com logrocket.com lr-ingest.io lr-in.com
        inspectlet.com heapanalytics.com kissmetrics.com quantummetric.com
        contentsquare.net contentsquare.com clicktale.net decibelinsight.net
        sessioncam.com
    """,
    "analytics_cdp": """
        mixpanel.com mxpnl.com segment.io segment.com amplitude.com nr-data.net
        chartbeat.com chartbeat.net parsely.com scorecardresearch.com quantserve.com
        quantcount.com hs-analytics.net hsadspixel.net hs-scripts.com usemessages.com
        munchkin.marketo.net pi.pardot.com omtrdc.net demdex.net everesttech.net
        2o7.net adobedtm.com tiqcdn.com ensighten.com stats.wp.com pixel.wp.com
        statcounter.com histats.com getclicky.com mc.yandex.ru mc.yandex.com
        hm.baidu.com cnzz.com
    """,
    "ad_networks_exchanges": """
        criteo.com criteo.net taboola.com outbrain.com adsrvr.org adnxs.com adnxs-simple.com
        appnexus.com rubiconproject.com pubmatic.com openx.net casalemedia.com 33across.com
        advertising.com adform.net smartadserver.com sharethrough.com indexww.com lijit.com
        sovrn.com media.net teads.tv tapad.com bidswitch.net mathtag.com serving-sys.com
        tremorhub.com 360yield.com gumgum.com smaato.net inmobi.com yieldmo.com
        adsymptotic.com amazon-adsystem.com contextweb.com pulsepoint.com spotx.tv
        rhythmone.com undertone.com triplelift.com 3lift.com sonobi.com stackadapt.com
        adroll.com dotomi.com conversantmedia.com sitescout.com yieldlab.net
        flashtalking.com innovid.com mookie1.com adition.com adscale.de zemanta.com
        mgid.com adskeeper.com revcontent.com bttrack.com tru.am
    """,
    "measurement_verification": """
        moatads.com doubleverify.com adsafeprotected.com iasds01.com
    """,
    "data_brokers_id_graph": """
        bluekai.com krxd.net exelator.com agkn.com eyeota.net rlcdn.com liveramp.com
        id5-sync.com crwdcntrl.net lotame.com bidr.io turn.com semasio.net nexac.com
        w55c.net mediaplex.com atdmt.com ml314.com adgrx.com
    """,
    "fingerprinting_device_id": """
        fingerprint.com fpjs.io fpcdn.io threatmetrix.com online-metrix.net iovation.com
    """,
    "ip_geolocation_lookups": """
        ipapi.co ip-api.com ipinfo.io ipify.org ipgeolocation.io geoip-db.com freegeoip.app
        ipwho.is ipwhois.app ipwhois.io geolocation-db.com extreme-ip-lookup.com
        ipregistry.co geoip-js.com api.country.is ipdata.co
    """,
    "malvertising_popunders": """
        propellerads.com popads.net exoclick.com adcash.com clickadu.com juicyads.com
        trafficjunky.net hilltopads.net popcash.net
    """,
    "sharing_widget_trackers": """
        addthis.com sharethis.com
    """,
}

def domains(s):
    return sorted(set(s.split()))

rules, rid = [], 1
for name, raw in CATEGORIES.items():
    rules.append({
        "id": rid, "priority": 1, "action": {"type": "block"},
        "condition": {
            "requestDomains": domains(raw),
            "domainType": "thirdParty",
            "excludedInitiatorDomains": EXCLUDED_INITIATORS,
            "resourceTypes": TYPES,
        },
    })
    rid += 1

# Reglas por ruta: bloquean el rastreo sin romper el resto del dominio
# (p. ej. el SDK de "Iniciar sesión con Facebook" sigue funcionando).
PATHS = (
    r"^https?://(connect\.facebook\.net/[^/]+/(fbevents|sdk/xfbml\.customerchat)\.js"
    r"|connect\.facebook\.net/signals/"
    r"|([a-z0-9-]+\.)?facebook\.com/tr[/?]"
    r"|([a-z0-9-]+\.)?google\.com/(pagead|ads/(ga-audiences|measurement)|ccm/collect)[/?])"
)
rules.append({
    "id": rid, "priority": 1, "action": {"type": "block"},
    "condition": {"regexFilter": PATHS, "domainType": "thirdParty",
                  "excludedInitiatorDomains": EXCLUDED_INITIATORS, "resourceTypes": TYPES},
})
rid += 1

# Beacons / <a ping>: auditoría de enlaces y telemetría de salida.
rules.append({
    "id": rid, "priority": 1, "action": {"type": "block"},
    "condition": {"resourceTypes": ["ping"], "excludedInitiatorDomains": EXCLUDED_INITIATORS},
})

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "privacidad-lite", "rules.json")
with open(out, "w") as f:
    json.dump(rules, f, separators=(",", ":"))
print(sum(len(r["condition"].get("requestDomains", [])) for r in rules), "dominios;", len(rules), "reglas ->", os.path.normpath(out))
