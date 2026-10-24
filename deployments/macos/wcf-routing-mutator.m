#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <SystemConfiguration/SCPreferencesPath.h>
#import <unistd.h>

static const NSUInteger WCFMaxInputBytes = 4 * 1024 * 1024;

static BOOL WCFExactKeys(NSDictionary *dictionary, NSArray<NSString *> *keys) {
    if (![dictionary isKindOfClass:[NSDictionary class]] || dictionary.count != keys.count) {
        return NO;
    }
    return [[NSSet setWithArray:dictionary.allKeys] isEqualToSet:[NSSet setWithArray:keys]];
}

static BOOL WCFJSONBool(id value, BOOL *result) {
    if (value == nil || CFGetTypeID((__bridge CFTypeRef)value) != CFBooleanGetTypeID()) {
        return NO;
    }
    *result = [value boolValue];
    return YES;
}

static BOOL WCFPlistFlag(id value, BOOL *present, BOOL *result) {
    if (value == nil) {
        *present = NO;
        *result = NO;
        return YES;
    }
    CFTypeRef raw = (__bridge CFTypeRef)value;
    if (CFGetTypeID(raw) == CFBooleanGetTypeID()) {
        *present = YES;
        *result = CFBooleanGetValue((CFBooleanRef)raw);
        return YES;
    }
    if (CFGetTypeID(raw) != CFNumberGetTypeID() || CFNumberIsFloatType((CFNumberRef)raw)) {
        return NO;
    }
    int64_t number = 0;
    if (!CFNumberGetValue((CFNumberRef)raw, kCFNumberSInt64Type, &number)) return NO;
    if (number != 0 && number != 1) {
        return NO;
    }
    *present = YES;
    *result = number == 1;
    return YES;
}

static BOOL WCFJSONIntegerOne(id value) {
    if (value == nil || CFGetTypeID((__bridge CFTypeRef)value) != CFNumberGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)(__bridge CFTypeRef)value)) return NO;
    int64_t number = 0;
    return CFNumberGetValue((CFNumberRef)(__bridge CFTypeRef)value,
                            kCFNumberSInt64Type, &number) && number == 1;
}

static BOOL WCFCanonicalUUID(NSString *value) {
    if (![value isKindOfClass:[NSString class]] || value.length != 36) {
        return NO;
    }
    const NSUInteger hyphens[] = {8, 13, 18, 23};
    for (NSUInteger index = 0; index < value.length; index++) {
        unichar character = [value characterAtIndex:index];
        BOOL hyphen = NO;
        for (NSUInteger h = 0; h < 4; h++) {
            hyphen = hyphen || index == hyphens[h];
        }
        if (hyphen) {
            if (character != '-') return NO;
        } else if (!((character >= '0' && character <= '9') ||
                     (character >= 'A' && character <= 'F'))) {
            return NO;
        }
    }
    return YES;
}

static BOOL WCFCanonicalName(NSString *value) {
    if (![value isKindOfClass:[NSString class]] || value.length == 0 || value.length > 255 ||
        ![value isEqualToString:[value stringByTrimmingCharactersInSet:
                                 [NSCharacterSet whitespaceAndNewlineCharacterSet]]] ||
        [value hasPrefix:@"*"] || [value hasPrefix:@"-"]) {
        return NO;
    }
    NSCharacterSet *controls = [NSCharacterSet controlCharacterSet];
    return [value rangeOfCharacterFromSet:controls].location == NSNotFound;
}

static BOOL WCFCanonicalPACURL(NSString *value) {
    if (![value isKindOfClass:[NSString class]] || value.length == 0 || value.length > 4096) {
        return NO;
    }
    NSError *error = nil;
    NSRegularExpression *expression = [NSRegularExpression
        regularExpressionWithPattern:@"^http://(127\\.0\\.0\\.1|localhost|\\[::1\\]):([1-9][0-9]{0,4})/proxy\\.pac(\\?v=[0-9a-f]{64})?\\z"
        options:0 error:&error];
    if (error != nil || [expression numberOfMatchesInString:value options:0
                                                      range:NSMakeRange(0, value.length)] != 1) {
        return NO;
    }
    NSRange colon = [value rangeOfString:@":" options:NSBackwardsSearch];
    NSRange slash = [value rangeOfString:@"/proxy.pac" options:NSBackwardsSearch];
    if (colon.location == NSNotFound || slash.location == NSNotFound || slash.location <= colon.location + 1) {
        return NO;
    }
    NSString *portText = [value substringWithRange:NSMakeRange(colon.location + 1,
                                                               slash.location - colon.location - 1)];
    NSInteger port = portText.integerValue;
    return port >= 1 && port <= 65535 && [portText isEqualToString:[NSString stringWithFormat:@"%ld", (long)port]];
}

static BOOL WCFCurrentServiceState(NSDictionary *service, NSString *serviceID,
                                   NSMutableDictionary **stateOut) {
    NSString *name = service[@"UserDefinedName"];
    if (!WCFCanonicalUUID(serviceID) || !WCFCanonicalName(name)) return NO;
    NSDictionary *proxies = service[@"Proxies"];
    if (proxies == nil) proxies = @{};
    if (![proxies isKindOfClass:[NSDictionary class]]) return NO;

    id rawURL = proxies[@"ProxyAutoConfigURLString"];
    BOOL urlPresent = rawURL != nil;
    if (urlPresent && (![rawURL isKindOfClass:[NSString class]] || [rawURL length] == 0 ||
                       [rawURL length] > 4096 ||
                       [rawURL rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location != NSNotFound)) {
        return NO;
    }
    BOOL enablePresent = NO, enabled = NO;
    if (!WCFPlistFlag(proxies[@"ProxyAutoConfigEnable"], &enablePresent, &enabled)) return NO;
    BOOL manualEnabled = NO;
    for (id rawKey in proxies) {
        if (![rawKey isKindOfClass:[NSString class]]) return NO;
        NSString *key = rawKey;
        if ([key isEqualToString:@"ProxyAutoConfigEnable"] || ![key hasSuffix:@"Enable"]) continue;
        BOOL present = NO, flag = NO;
        if (!WCFPlistFlag(proxies[key], &present, &flag)) return NO;
        manualEnabled = manualEnabled || (present && flag);
    }
    *stateOut = [@{
        @"service_id": serviceID,
        @"service_name": name,
        @"url_present": @(urlPresent),
        @"enable_present": @(enablePresent),
        @"enabled": @(enabled),
        @"manual_enabled": @(manualEnabled),
    } mutableCopy];
    if (urlPresent) (*stateOut)[@"url"] = rawURL;
    return YES;
}

static NSArray<NSDictionary *> *WCFActiveServices(NSDictionary *root) {
    NSString *currentSet = root[@"CurrentSet"];
    if (![currentSet isKindOfClass:[NSString class]] || ![currentSet hasPrefix:@"/Sets/"]) return nil;
    NSString *setID = [currentSet substringFromIndex:6];
    if (!WCFCanonicalUUID(setID)) return nil;
    NSDictionary *sets = root[@"Sets"];
    NSDictionary *set = [sets isKindOfClass:[NSDictionary class]] ? sets[setID] : nil;
    NSDictionary *network = [set isKindOfClass:[NSDictionary class]] ? set[@"Network"] : nil;
    NSDictionary *links = [network isKindOfClass:[NSDictionary class]] ? network[@"Service"] : nil;
    NSDictionary *allServices = root[@"NetworkServices"];
    if (![links isKindOfClass:[NSDictionary class]] ||
        ![allServices isKindOfClass:[NSDictionary class]]) return nil;
    NSArray<NSString *> *serviceIDs = [[links allKeys] sortedArrayUsingSelector:@selector(compare:)];
    if (serviceIDs.count == 0 || serviceIDs.count > 128) return nil;
    NSMutableArray<NSDictionary *> *result = [NSMutableArray array];
    NSMutableSet<NSString *> *names = [NSMutableSet set];
    for (id rawServiceID in serviceIDs) {
        if (![rawServiceID isKindOfClass:[NSString class]]) return nil;
        NSString *serviceID = rawServiceID;
        NSDictionary *link = links[serviceID];
        if (!WCFCanonicalUUID(serviceID) || ![link isKindOfClass:[NSDictionary class]] ||
            link.count != 1 || ![link[@"__LINK__"] isEqualToString:
                                  [@"/NetworkServices/" stringByAppendingString:serviceID]]) return nil;
        NSDictionary *service = allServices[serviceID];
        if (![service isKindOfClass:[NSDictionary class]]) return nil;
        BOOL inactivePresent = NO, inactive = NO;
        if (!WCFPlistFlag(service[@"__INACTIVE__"], &inactivePresent, &inactive)) return nil;
        if (inactivePresent && inactive) continue;
        NSMutableDictionary *state = nil;
        if (!WCFCurrentServiceState(service, serviceID, &state) ||
            [names containsObject:state[@"service_name"]]) return nil;
        [names addObject:state[@"service_name"]];
        [result addObject:state];
    }
    return result.count > 0 ? result : nil;
}

static BOOL WCFValidateExpectedService(NSDictionary *service) {
    BOOL urlPresent = NO, enablePresent = NO, enabled = NO, manualEnabled = NO;
    NSArray *keys = nil;
    if (!WCFJSONBool(service[@"url_present"], &urlPresent) ||
        !WCFJSONBool(service[@"enable_present"], &enablePresent) ||
        !WCFJSONBool(service[@"enabled"], &enabled) ||
        !WCFJSONBool(service[@"manual_enabled"], &manualEnabled)) return NO;
    keys = urlPresent ? @[@"service_id", @"service_name", @"url_present", @"url",
                          @"enable_present", @"enabled", @"manual_enabled"]
                      : @[@"service_id", @"service_name", @"url_present",
                          @"enable_present", @"enabled", @"manual_enabled"];
    if (!WCFExactKeys(service, keys) || !WCFCanonicalUUID(service[@"service_id"]) ||
        !WCFCanonicalName(service[@"service_name"]) || (!enablePresent && enabled)) return NO;
    if (urlPresent) {
        NSString *url = service[@"url"];
        if (![url isKindOfClass:[NSString class]] || url.length == 0 || url.length > 4096 ||
            [url rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location != NSNotFound) return NO;
    }
    return YES;
}

static BOOL WCFValidateDesired(NSDictionary *desired) {
    BOOL urlPresent = NO, enablePresent = NO, enabled = NO;
    if (!WCFJSONBool(desired[@"url_present"], &urlPresent) ||
        !WCFJSONBool(desired[@"enable_present"], &enablePresent) ||
        !WCFJSONBool(desired[@"enabled"], &enabled)) return NO;
    NSArray *keys = urlPresent ? @[@"url_present", @"url", @"enable_present", @"enabled"]
                               : @[@"url_present", @"enable_present", @"enabled"];
    if (!WCFExactKeys(desired, keys) || (!enablePresent && enabled) || (enabled && !urlPresent)) return NO;
    return !urlPresent || WCFCanonicalPACURL(desired[@"url"]);
}

static BOOL WCFValidateRequest(NSDictionary *request) {
    if (!WCFExactKeys(request, @[@"schema_version", @"expected_services",
                                @"target_service_id", @"desired"]) ||
        !WCFJSONIntegerOne(request[@"schema_version"]) ||
        !WCFCanonicalUUID(request[@"target_service_id"]) ||
        !WCFValidateDesired(request[@"desired"])) return NO;
    NSArray *expected = request[@"expected_services"];
    if (![expected isKindOfClass:[NSArray class]] || expected.count == 0 || expected.count > 128) return NO;
    NSString *previousID = nil;
    BOOL targetFound = NO;
    NSMutableSet<NSString *> *names = [NSMutableSet set];
    for (id rawService in expected) {
        if (![rawService isKindOfClass:[NSDictionary class]]) return NO;
        NSDictionary *service = rawService;
        if (!WCFValidateExpectedService(service) ||
            (previousID != nil && [previousID compare:service[@"service_id"]] != NSOrderedAscending) ||
            [names containsObject:service[@"service_name"]]) return NO;
        previousID = service[@"service_id"];
        [names addObject:service[@"service_name"]];
        targetFound = targetFound || [service[@"service_id"] isEqualToString:request[@"target_service_id"]];
    }
    return targetFound;
}

static int WCFFail(NSString *message) {
    const char *text = message.UTF8String;
    if (text != NULL) dprintf(STDERR_FILENO, "wcf-routing-mutator: %s\n", text);
    return 1;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
		(void)argv;
        if (argc != 1 || getuid() != 0 || geteuid() != 0) return WCFFail(@"root-only invocation required");
        NSFileHandle *input = [NSFileHandle fileHandleWithStandardInput];
        NSData *payload = [input readDataToEndOfFile];
        if (payload.length == 0 || payload.length > WCFMaxInputBytes) return WCFFail(@"invalid bounded input");
        NSError *jsonError = nil;
        id decoded = [NSJSONSerialization JSONObjectWithData:payload options:0 error:&jsonError];
        if (jsonError != nil || ![decoded isKindOfClass:[NSDictionary class]] ||
            !WCFValidateRequest(decoded)) return WCFFail(@"invalid mutation request");
        NSDictionary *request = decoded;

        SCPreferencesRef preferences = SCPreferencesCreate(NULL,
            CFSTR("ai.webcook.wcf-client.routing-mutator"), NULL);
        if (preferences == NULL) return WCFFail(@"could not create preferences session");
        BOOL locked = SCPreferencesLock(preferences, TRUE);
        if (!locked) {
            CFRelease(preferences);
            return WCFFail(@"could not lock preferences");
        }
        int result = 1;
        @try {
            CFDictionaryRef rootRef = SCPreferencesPathGetValue(preferences, CFSTR("/"));
            NSDictionary *root = (__bridge NSDictionary *)rootRef;
            NSArray *current = [root isKindOfClass:[NSDictionary class]] ? WCFActiveServices(root) : nil;
            if (current == nil || ![current isEqualToArray:request[@"expected_services"]]) {
                result = WCFFail(@"locked compare rejected changed topology or routing");
            } else {
                NSString *targetID = request[@"target_service_id"];
                NSString *path = [NSString stringWithFormat:@"/NetworkServices/%@/Proxies", targetID];
                CFDictionaryRef proxiesRef = SCPreferencesPathGetValue(preferences, (__bridge CFStringRef)path);
                NSDictionary *oldProxies = (__bridge NSDictionary *)proxiesRef;
                if (oldProxies != nil && ![oldProxies isKindOfClass:[NSDictionary class]]) {
                    result = WCFFail(@"target proxy dictionary changed");
                } else {
                    NSMutableDictionary *proxies = oldProxies == nil ?
                        [NSMutableDictionary dictionary] : [oldProxies mutableCopy];
                    NSDictionary *desired = request[@"desired"];
                    if ([desired[@"url_present"] boolValue]) {
                        proxies[@"ProxyAutoConfigURLString"] = desired[@"url"];
                    } else {
                        [proxies removeObjectForKey:@"ProxyAutoConfigURLString"];
                    }
                    if ([desired[@"enable_present"] boolValue]) {
                        // SystemConfiguration proxy flags are CFNumber values. A
                        // bridged CFBoolean looks enabled to networksetup but is
                        // ignored by CFNetworkCopySystemProxySettings.
                        proxies[@"ProxyAutoConfigEnable"] = [NSNumber numberWithInt:
                            [desired[@"enabled"] boolValue] ? 1 : 0];
                    } else {
                        [proxies removeObjectForKey:@"ProxyAutoConfigEnable"];
                    }
                    if (!SCPreferencesPathSetValue(preferences, (__bridge CFStringRef)path,
                                                   (__bridge CFDictionaryRef)proxies) ||
                        !SCPreferencesCommitChanges(preferences) ||
                        !SCPreferencesApplyChanges(preferences)) {
                        result = WCFFail(@"atomic preferences commit failed");
                    } else {
                        result = 0;
                    }
                }
            }
        } @catch (NSException *exception) {
            result = WCFFail(@"preferences transaction raised an exception");
        }
        if (!SCPreferencesUnlock(preferences)) result = WCFFail(@"preferences unlock failed");
        CFRelease(preferences);
        return result;
    }
}
