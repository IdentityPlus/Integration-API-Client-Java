package identity.plus.api.json;
import java.io.OutputStream;
import java.io.Serializable;

import javax.json.Json;
import javax.json.JsonObject;
import javax.json.JsonObjectBuilder;
import javax.json.JsonWriter;

import identity.plus.api.Identity_Plus_Utils;

public interface API_Object extends Serializable {

    /** The object's fields as JSON, without the root name. */
    default JsonObject json_object_v1() {
        return Json_Codec.encode(this);
    }

    default JsonObject json_object_v2() {
        return Json_Codec.encode_v2(this);
    }

    /** Same as {@link #json_object()}, as a builder, for callers that add to it. */
    default JsonObjectBuilder json_build_v1() {
        return Json.createObjectBuilder(json_object_v1());
    }

    default JsonObjectBuilder json_build_v2() {
        return Json.createObjectBuilder(json_object_v2());
    }

    /** The full wire form: {@code {"Type-Name": { ...fields... }}}. */
    default JsonObject json_root_v1() {
        return Json.createObjectBuilder()
                .add(Identity_Plus_Utils.json_name(getClass()), json_object_v1())
                .build();
    }

    default JsonObject json_root_v2() {
        return Json.createObjectBuilder()
                .add(Identity_Plus_Utils.json_name(getClass()), json_object_v2())
                .build();
    }

    default String to_json_v1() {
        return json_root_v1().toString();
    }

    default void to_json_v1(OutputStream os) {
        try (JsonWriter writer = Json.createWriter(os)) {
            writer.writeObject(json_root_v1());
        }
    }
}
