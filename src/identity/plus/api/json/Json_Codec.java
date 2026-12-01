package identity.plus.api.json;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import javax.json.Json;
import javax.json.JsonArrayBuilder;
import javax.json.JsonObject;
import javax.json.JsonObjectBuilder;
import javax.json.JsonString;
import javax.json.JsonValue;
import javax.json.JsonValue.ValueType;

/**
 * Maps records to and from the REST JSON of both API versions.
 * Decoding accepts either format. Encoding writes the format asked for:
 *   V1: kebab-case keys, enums with spaces, null / empty / zero values left out
 *   V2: snake_case keys (as declared), enums by name, only nulls left out (round-trips exactly)
 * Unknown keys are ignored.
 */
public final class Json_Codec {
    private Json_Codec() {}

    public enum Format { V1, V2 }

    private record Property(String name, int slot, Method accessor, Class<?> type) {
        String key(Format f) { return f == Format.V1 ? name.replace('_', '-') : name; }
    }
    private record Schema(Constructor<?> ctor, List<Property> properties, Map<String, Property> by_key) {}

    private static final ClassValue<Schema> SCHEMAS = new ClassValue<>() {
        @Override protected Schema computeValue(Class<?> type) {
            RecordComponent[] rc = type.getRecordComponents();
            if (rc == null) throw new IllegalArgumentException(type + " is not a record");

            Class<?>[] sig = new Class<?>[rc.length];
            List<Property> props = new ArrayList<>();
            Map<String, Property> by_key = new HashMap<>();

            for (int i = 0; i < rc.length; i++) {
                sig[i] = rc[i].getType();
                if (sig[i].isPrimitive())
                    throw new IllegalStateException(type.getSimpleName() + "." + rc[i].getName() + ": use boxed types");

                Property p = new Property(rc[i].getName(), i, rc[i].getAccessor(), sig[i]);
                props.add(p);
                by_key.put(p.key(Format.V1), p);   // local-user-name
                by_key.put(p.key(Format.V2), p);   // local_user_name
            }

            try {
                return new Schema(type.getDeclaredConstructor(sig), List.copyOf(props), Map.copyOf(by_key));
            }
            catch (NoSuchMethodException e) { throw new IllegalStateException(e); }
        }
    };

    // ------------------------------------------------------------------ decode: either format

    public static <T extends Record> T decode(Class<T> type, JsonObject json) {
        Schema s = SCHEMAS.get(type);
        Object[] args = new Object[s.ctor().getParameterCount()];

        json.forEach((key, value) -> {
            Property p = s.by_key().get(key);
            if (p != null) args[p.slot()] = read(p, value);   // unknown keys are ignored
        });

        try {
            return type.cast(s.ctor().newInstance(args));
        }
        catch (InvocationTargetException e) {
            throw new IllegalArgumentException("Invalid " + type.getSimpleName(), e.getCause());
        }
        catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ encode: the format asked for

    public static JsonObject encode(Object o)    { return encode(o, Format.V1); }
    public static JsonObject encode_v2(Object o) { return encode(o, Format.V2); }

    public static JsonObject encode(Object o, Format format) {
        Schema s = SCHEMAS.get(o.getClass());
        JsonObjectBuilder b = Json.createObjectBuilder();

        try {
            for (Property p : s.properties()) {
                Object v = p.accessor().invoke(o);
                if (!omit(v, format)) b.add(p.key(format), write(v, format));
            }
        }
        catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }

        return b.build();
    }

    // ------------------------------------------------------------------ values

    private static Object read(Property p, JsonValue v) {
        if (v.getValueType() == ValueType.NULL) return null;
        Class<?> t = p.type();

        try {
            if (t == List.class) return v.asJsonArray().stream().map(Json_Codec::text).toList();
            if (t == Map.class) {
                Map<String, String> m = new TreeMap<>();
                v.asJsonObject().forEach((k, x) -> m.put(k, text(x)));
                return Collections.unmodifiableMap(m);
            }

            String s = text(v);
            if (t == String.class)     return s;
            if (t == BigInteger.class) return s.isEmpty() ? BigInteger.ZERO : new BigInteger(s);
            if (t == BigDecimal.class) return s.isEmpty() ? BigDecimal.ZERO : new BigDecimal(s);
            if (t == Boolean.class)    return Boolean.valueOf(s);
            if (t == Date.class)       return new Date(Long.parseLong(s));
            if (t == byte[].class)     return Base64.getDecoder().decode(s);
            if (t.isEnum())            return enum_value(t, s.replace(' ', '_').replace('-', '_'));   // V1 and V2
        }
        catch (RuntimeException e) {
            throw new IllegalArgumentException("Cannot map '" + p.name() + "' = " + v, e);
        }

        throw new IllegalStateException("Unsupported type " + t + " for " + p.name());
    }

    private static JsonValue write(Object v, Format format) {
        if (v instanceof String s)     return Json.createValue(s);
        if (v instanceof BigInteger n) return Json.createValue(n);
        if (v instanceof BigDecimal n) return Json.createValue(n);
        if (v instanceof Boolean f)    return f ? JsonValue.TRUE : JsonValue.FALSE;
        if (v instanceof Date d)       return Json.createValue(d.getTime());
        if (v instanceof byte[] b)     return Json.createValue(Base64.getEncoder().encodeToString(b));
        if (v instanceof Enum<?> e)    return Json.createValue(format == Format.V1 ? e.name().replace('_', ' ') : e.name());
        if (v instanceof List<?> l) {
            JsonArrayBuilder a = Json.createArrayBuilder();
            l.forEach(x -> { if (x == null) a.addNull(); else a.add(String.valueOf(x)); });
            return a.build();
        }
        if (v instanceof Map<?, ?> m) {
            JsonObjectBuilder o = Json.createObjectBuilder();
            m.forEach((k, x) -> { if (x != null) o.add(String.valueOf(k), String.valueOf(x)); });
            return o.build();
        }

        throw new IllegalStateException("Unsupported type: " + v.getClass());
    }

    /** V1 leaves out null, empty and zero values; V2 leaves out only nulls. Booleans are always sent. */
    private static boolean omit(Object v, Format format) {
        if (v == null) return true;
        if (format == Format.V2) return false;
        return v instanceof String s && s.isEmpty()
            || v instanceof BigInteger n && n.signum() == 0
            || v instanceof BigDecimal n && n.signum() == 0
            || v instanceof byte[] b && b.length == 0
            || v instanceof List<?> l && l.isEmpty()
            || v instanceof Map<?, ?> m && m.isEmpty();
    }

    private static String text(JsonValue v) {
        return switch (v.getValueType()) {
            case STRING -> ((JsonString) v).getString();
            case NULL   -> null;
            default     -> v.toString();   // numbers, true/false, nested values
        };
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Object enum_value(Class<?> t, String s) { return Enum.valueOf((Class) t, s); }
}