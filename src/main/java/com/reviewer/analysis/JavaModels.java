package com.reviewer.analysis;

import java.util.Set;

/** What the analyzer assumes about JDK, Servlet and JDBC APIs. No application or benchmark names. */
final class JavaModels {
    private JavaModels() {}

    static final Set<String> NUMERIC_TYPES = Set.of("int", "long", "short", "byte", "float", "double", "boolean",
        "Integer", "Long", "Short", "Byte", "Float", "Double", "Boolean", "BigInteger", "BigDecimal", "UUID",
        "AtomicInteger", "AtomicLong", "LocalDate", "LocalDateTime", "Instant");

    /** Static conversions whose result cannot contain attacker-chosen syntax. */
    static final Set<String> NEUTRALIZING = Set.of("parseInt", "parseLong", "parseShort", "parseByte",
        "parseDouble", "parseFloat", "parseBoolean", "parseUnsignedInt", "parseUnsignedLong", "fromString",
        "nanoTime", "currentTimeMillis", "randomUUID", "hashCode", "length", "size", "indexOf", "ordinal");

    static final Set<String> NUMERIC_FACTORIES = Set.of("Integer", "Long", "Short", "Byte", "Double", "Float",
        "Boolean", "Math", "BigInteger", "BigDecimal", "UUID", "LocalDate", "LocalDateTime", "Instant");

    /** Libraries whose results depend only on their arguments and receiver. */
    static final Set<String> PURE_TYPES = Set.of("String", "StringBuilder", "StringBuffer", "Character",
        "Objects", "Arrays", "Collections", "List", "Set", "Map", "Optional", "Base64", "URLDecoder",
        "URLEncoder", "StringUtils", "StringEscapeUtils", "Stream", "Collectors", "Hex");

    static final Set<String> LIST_TYPES = Set.of("ArrayList", "LinkedList", "Vector", "Stack", "ArrayDeque",
        "HashSet", "LinkedHashSet", "TreeSet", "CopyOnWriteArrayList");

    static final Set<String> MAP_TYPES = Set.of("HashMap", "LinkedHashMap", "TreeMap", "Hashtable",
        "ConcurrentHashMap", "Properties");

    static final Set<String> REQUEST_TYPES = Set.of("javax.servlet.http.HttpServletRequest",
        "jakarta.servlet.http.HttpServletRequest", "javax.servlet.ServletRequest",
        "jakarta.servlet.ServletRequest", "javax.servlet.http.HttpServletRequestWrapper",
        "jakarta.servlet.http.HttpServletRequestWrapper");

    static final Set<String> REQUEST_SOURCES = Set.of("getParameter", "getParameterValues", "getParameterMap",
        "getParameterNames", "getHeader", "getHeaders", "getHeaderNames", "getCookies", "getQueryString",
        "getRequestURI", "getRequestURL", "getPathInfo", "getPathTranslated", "getInputStream", "getReader",
        "getPart", "getParts");

    /** Network endpoints whose input stream is controlled by the peer. */
    static final Set<String> NETWORK_TYPES = Set.of("Socket", "java.net.Socket", "URLConnection",
        "java.net.URLConnection", "HttpURLConnection", "java.net.HttpURLConnection",
        "HttpsURLConnection", "javax.net.ssl.HttpsURLConnection");

    static final Set<String> ENTRY_ANNOTATIONS = Set.of("RequestParam", "PathVariable", "RequestBody",
        "RequestHeader", "CookieValue", "MatrixVariable", "ModelAttribute", "QueryParam", "PathParam",
        "FormParam", "HeaderParam", "CookieParam");

    static final Set<String> MUTATORS = Set.of("add", "addAll", "append", "insert", "put", "putAll", "push",
        "offer", "addFirst", "addLast", "set", "setValue", "setProperty", "write", "concat");

    static final Set<String> STATEMENT_TYPES = Set.of("java.sql.Statement", "java.sql.PreparedStatement",
        "java.sql.CallableStatement");
    static final Set<String> CONNECTION_TYPES = Set.of("java.sql.Connection");
    static final Set<String> TEMPLATE_TYPES = Set.of("org.springframework.jdbc.core.JdbcTemplate",
        "org.springframework.jdbc.core.JdbcOperations");
    static final Set<String> ORM_TYPES = Set.of("javax.persistence.EntityManager",
        "jakarta.persistence.EntityManager", "org.hibernate.Session", "org.hibernate.classic.Session",
        "org.hibernate.StatelessSession");

    static final Set<String> QUALIFIED_PACKAGES = Set.of("java.sql", "javax.servlet.http",
        "jakarta.servlet.http", "javax.servlet", "jakarta.servlet", "org.springframework.jdbc.core",
        "javax.persistence", "jakarta.persistence", "org.hibernate", "org.hibernate.classic");

    static final Set<String> STATEMENT_SINKS = Set.of("execute", "executeQuery", "executeUpdate",
        "executeLargeUpdate", "addBatch");
    static final Set<String> CONNECTION_SINKS = Set.of("prepareStatement", "prepareCall", "nativeSQL");
    static final Set<String> TEMPLATE_SINKS = Set.of("execute", "query", "queryForObject", "queryForList",
        "queryForRowSet", "queryForMap", "queryForInt", "queryForLong", "queryForStream", "update",
        "batchUpdate");
    static final Set<String> ORM_SINKS = Set.of("createQuery", "createNativeQuery", "createSQLQuery");

    static boolean isSinkName(String name) {
        return STATEMENT_SINKS.contains(name) || CONNECTION_SINKS.contains(name)
            || TEMPLATE_SINKS.contains(name) || ORM_SINKS.contains(name);
    }
}
