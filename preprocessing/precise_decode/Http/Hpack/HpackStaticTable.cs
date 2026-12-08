namespace PreciseDecode.HTTP.Hpack
{
    /// <summary>
    /// HPACK 静态表（RFC 7541 Appendix A）。
    /// <para>
    /// 静态表共 61 条目，索引从 1 开始，不可修改。
    /// 本类以 <c>static readonly</c> 数组的形式提供，
    /// 避免每次查询时创建临时对象。
    /// </para>
    /// </summary>
    internal static class HpackStaticTable
    {
        /// <summary>
        /// 静态表条目（index 从 1 开始，数组 index 0 为无效占位）。
        /// </summary>
        private static readonly (string Name, string Value)[] Entries =
        [
            ("", ""),                                       // [0] 无效占位
            (":authority",                  ""),            // [1]
            (":method",                     "GET"),         // [2]
            (":method",                     "POST"),        // [3]
            (":path",                       "/"),           // [4]
            (":path",                       "/index.html"), // [5]
            (":scheme",                     "http"),        // [6]
            (":scheme",                     "https"),       // [7]
            (":status",                     "200"),         // [8]
            (":status",                     "204"),         // [9]
            (":status",                     "206"),         // [10]
            (":status",                     "304"),         // [11]
            (":status",                     "400"),         // [12]
            (":status",                     "404"),         // [13]
            (":status",                     "500"),         // [14]
            ("accept-charset",              ""),            // [15]
            ("accept-encoding",             "gzip, deflate"),// [16]
            ("accept-language",             ""),            // [17]
            ("accept-ranges",               ""),            // [18]
            ("accept",                      ""),            // [19]
            ("access-control-allow-origin", ""),            // [20]
            ("age",                         ""),            // [21]
            ("allow",                       ""),            // [22]
            ("authorization",               ""),            // [23]
            ("cache-control",               ""),            // [24]
            ("content-disposition",         ""),            // [25]
            ("content-encoding",            ""),            // [26]
            ("content-language",            ""),            // [27]
            ("content-length",              ""),            // [28]
            ("content-location",            ""),            // [29]
            ("content-range",               ""),            // [30]
            ("content-type",                ""),            // [31]
            ("cookie",                      ""),            // [32]
            ("date",                        ""),            // [33]
            ("etag",                        ""),            // [34]
            ("expect",                      ""),            // [35]
            ("expires",                     ""),            // [36]
            ("from",                        ""),            // [37]
            ("host",                        ""),            // [38]
            ("if-match",                    ""),            // [39]
            ("if-modified-since",           ""),            // [40]
            ("if-none-match",               ""),            // [41]
            ("if-range",                    ""),            // [42]
            ("if-unmodified-since",         ""),            // [43]
            ("last-modified",               ""),            // [44]
            ("link",                        ""),            // [45]
            ("location",                    ""),            // [46]
            ("max-forwards",                ""),            // [47]
            ("proxy-authenticate",          ""),            // [48]
            ("proxy-authorization",         ""),            // [49]
            ("range",                       ""),            // [50]
            ("referer",                     ""),            // [51]
            ("refresh",                     ""),            // [52]
            ("retry-after",                 ""),            // [53]
            ("server",                      ""),            // [54]
            ("set-cookie",                  ""),            // [55]
            ("strict-transport-security",   ""),            // [56]
            ("transfer-encoding",           ""),            // [57]
            ("user-agent",                  ""),            // [58]
            ("vary",                        ""),            // [59]
            ("via",                         ""),            // [60]
            ("www-authenticate",            ""),            // [61]
        ];

        /// <summary>静态表条目数（不含占位 0）。</summary>
        public const int Count = 61;

        /// <summary>
        /// 查询静态表中第 <paramref name="index"/> 个条目（1-based）。
        /// </summary>
        /// <returns>有效范围内返回对应 (Name, Value)；越界返回 (null, null)。</returns>
        public static (string? Name, string? Value) Get(int index)
        {
            if (index < 1 || index >= Entries.Length)
                return (null, null);
            var e = Entries[index];
            return (e.Name, e.Value);
        }

        /// <summary>
        /// 判断给定索引是否在静态表有效范围（1-61）内。
        /// </summary>
        public static bool IsValid(int index) => index >= 1 && index <= Count;
    }
}
