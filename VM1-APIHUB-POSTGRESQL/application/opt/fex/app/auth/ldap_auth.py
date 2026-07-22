import re

from typing import Optional



import ldap

import ldap.filter



from app.config import AD_HOST, AD_DOMAIN, AD_BASE_DN, GROUP_ROLE_MAP, PRIMARY_GID_ROLE_MAP, UID_ROLE_MAP

from app.logging_conf import log



_SAFE_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")



# ---------------------------------------------------------------------------

# LDAP Authentication

# ---------------------------------------------------------------------------



def resolve_roles_from_ad_attrs(member_of: list[str], uid: int, gid: int) -> list[str]:

    """

    Shared AD-group -> platform-role mapping. Used by both the password

    LDAP bind path (ldap_authenticate) and the Kerberos/SPNEGO SSO path

    (app/sso.py) so a user gets identical roles regardless of which auth

    method they used.

    """

    roles = []

    for group_dn in member_of:

        try:

            # str2dn returns e.g. [[('CN', 'Sales, EMEA', 1)], [('OU', 'Groups', 1)], ...]

            first_rdn = ldap.dn.str2dn(group_dn)[0][0]

            attr_type, attr_value, _ = first_rdn

            if attr_type.lower() != "cn":

                continue

            cn = attr_value.lower()

        except Exception:

            continue



        cn_prefix = cn.split("@")[0] if "@" in cn else cn

        if cn_prefix in GROUP_ROLE_MAP:

            role = GROUP_ROLE_MAP[cn_prefix]

            if role not in roles:

                roles.append(role)



    if gid in PRIMARY_GID_ROLE_MAP:

        role = PRIMARY_GID_ROLE_MAP[gid]

        if role not in roles:

            roles.append(role)



    if uid in UID_ROLE_MAP:

        role = UID_ROLE_MAP[uid]

        if role not in roles:

            roles.append(role)



    return roles





def ldap_authenticate(username: str, password: str) -> Optional[dict]:

    

    if not password or not password.strip():

        return None

    if not _SAFE_USERNAME_RE.match(username):

        return None



    conn = None



    try:



        conn = ldap.initialize(AD_HOST)



        conn.set_option(ldap.OPT_REFERRALS, 0)



        conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)



        conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)







        upn = f"{username}@{AD_DOMAIN}"



        

        conn.simple_bind_s(upn, password)







        search_filter = ldap.filter.filter_format(



            "(&(objectClass=user)(sAMAccountName=%s))", [username]



        )



        results = conn.search_s(



            AD_BASE_DN, ldap.SCOPE_SUBTREE, search_filter,



            ["sAMAccountName", "mail", "memberOf", "displayName", "uidNumber", "gidNumber"]



        )



        if not results:



            return None







        dn, attrs = results[0]



        member_of = [m.decode() for m in attrs.get("memberOf", [])]



        uid = int(attrs.get("uidNumber", [b"65534"])[0].decode())



        gid = int(attrs.get("gidNumber", [b"65534"])[0].decode())



        roles = resolve_roles_from_ad_attrs(member_of, uid, gid)



        if not roles:



            log.warning("ldap_no_role", username=username, groups=member_of, gid=gid)



            return None







        return {



            "user_id":      upn,



            "email":        attrs.get("mail", [upn.encode()])[0].decode(),



            "display_name": attrs.get("displayName", [username.encode()])[0].decode(),



            "roles":        roles,



            "uid":          uid,



            "gid":          gid,



        }







    except ldap.INVALID_CREDENTIALS:



        return None

    except Exception as e:



        log.error("ldap_error", error=str(e))



        return None

    finally:



        if conn:



            try:



                conn.unbind_s()



            except Exception:



                pass
