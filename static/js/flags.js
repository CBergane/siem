(function () {
  // Assigned ISO alpha-2 codes; XK preserves the existing Natural Earth Kosovo code.
  var countryCodes = new Set((
    'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE ' +
    'BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD ' +
    'CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM ' +
    'DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF ' +
    'GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ' +
    'ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN ' +
    'KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME ' +
    'MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA ' +
    'NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM ' +
    'PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI ' +
    'SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK ' +
    'TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI ' +
    'VN VU WF WS XK YE YT ZA ZM ZW'
  ).split(' '));

  function fallbackHtml() {
    return '<span class="text-xl" role="img" aria-label="Unknown country">&#127757;</span>';
  }

  function flagHtml(countryCode) {
    try {
      var cc = (countryCode || '').toString().trim();
      if (!/^[A-Za-z]{2}$/.test(cc)) {
        return fallbackHtml();
      }
      cc = cc.toUpperCase();
      if (!countryCodes.has(cc)) return fallbackHtml();
      var flag = String.fromCodePoint(cc.charCodeAt(0) + 127397, cc.charCodeAt(1) + 127397);
      return '<span role="img" aria-label="' + cc + ' flag">' + flag + '</span>';
    } catch (err) {
      return fallbackHtml();
    }
  }

  function renderFlags(root) {
    var scope = root || document;
    var nodes = Array.from(scope.querySelectorAll('.flag-slot'));
    if (scope.matches && scope.matches('.flag-slot')) nodes.unshift(scope);
    nodes.forEach(function (node) {
      var cc = node.getAttribute('data-cc') || '';
      node.innerHTML = flagHtml(cc);
    });
  }

  window.flagHtml = flagHtml;
  window.renderFlags = renderFlags;
})();
