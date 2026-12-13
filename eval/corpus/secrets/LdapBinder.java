import java.util.Hashtable;

public class LdapBinder {
    public Hashtable<String, String> environment() {
        String pwd = "Winter2024!ldap";
        Hashtable<String, String> env = new Hashtable<>();
        env.put("java.naming.security.principal", "cn=svc,dc=example,dc=com");
        env.put("java.naming.security.credentials", pwd);
        return env;
    }
}
