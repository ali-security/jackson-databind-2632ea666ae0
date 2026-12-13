package com.fasterxml.jackson.databind.deser.dos;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.deser.DeserializationProblemHandler;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;

/**
 * Additional regression tests for [databind#3590] (CVE-2022-42003): very deep
 * nesting of single-element Arrays, with
 * {@link DeserializationFeature#UNWRAP_SINGLE_VALUE_ARRAYS} enabled, must not
 * lead to unbounded recursion (and {@link StackOverflowError}) for any of
 * the scalar (primitive, wrapper, String-like, Date-like) deserializers.
 */
public class DeepArrayWrappingForScalarDeserTest extends BaseMapTest
{
    // Deep enough to overflow the stack without the fix
    private final static int TOO_DEEP_NESTING = 50000;

    // Moderate nesting must still be accepted
    private final static int ALLOWED_NESTING = 5;

    enum ABC { A, B, C; }

    static class ScalarBean {
        public int primInt;
        public Integer wrapperInt;
        public boolean primBoolean;
        public double primDouble;
        public String str;
        public Date date;
    }

    // Problem handler that "recovers" from nested-array problems by returning
    // a value, without consuming the offending content.
    static class LenientNestingHandler extends DeserializationProblemHandler
    {
        @Override
        public Object handleUnexpectedToken(DeserializationContext ctxt,
                JavaType targetType, JsonToken t, JsonParser p,
                String failureMsg)
        {
            if ((failureMsg == null) || !failureMsg.contains("nested Arrays")) {
                return NOT_HANDLED;
            }
            Class<?> raw = targetType.getRawClass();
            if (raw == Integer.class || raw == Integer.TYPE) {
                return Integer.valueOf(42);
            }
            if (raw == Boolean.class || raw == Boolean.TYPE) {
                return Boolean.TRUE;
            }
            if (raw == String.class) {
                return "x";
            }
            if (raw == ABC.class) {
                return ABC.B;
            }
            if (raw == Date.class) {
                return new Date(0L);
            }
            return NOT_HANDLED;
        }
    }

    private final ObjectMapper MAPPER = jsonMapperBuilder()
            .enable(DeserializationFeature.UNWRAP_SINGLE_VALUE_ARRAYS)
            .build();

    /*
    /**********************************************************
    /* Root-level scalar values
    /**********************************************************
     */

    public void testDeepWrappingForBooleans() throws Exception
    {
        _testTooDeep(Boolean.class, "true");
        _testTooDeep(Boolean.TYPE, "true");
        _testTooDeep(AtomicBoolean.class, "true");
    }

    public void testDeepWrappingForIntegralNumbers() throws Exception
    {
        _testTooDeep(Byte.class, "12");
        _testTooDeep(Byte.TYPE, "12");
        _testTooDeep(Short.class, "123");
        _testTooDeep(Short.TYPE, "123");
        _testTooDeep(Integer.class, "123");
        _testTooDeep(Integer.TYPE, "123");
        _testTooDeep(Long.class, "123");
        _testTooDeep(Long.TYPE, "123");
        _testTooDeep(BigInteger.class, "123");
    }

    public void testDeepWrappingForFloatingPointNumbers() throws Exception
    {
        _testTooDeep(Float.class, "0.25");
        _testTooDeep(Float.TYPE, "0.25");
        _testTooDeep(Double.class, "0.25");
        _testTooDeep(Double.TYPE, "0.25");
        _testTooDeep(BigDecimal.class, "0.25");
        _testTooDeep(Number.class, "0.25");
    }

    public void testDeepWrappingForCharacters() throws Exception
    {
        _testTooDeep(Character.class, quote("c"));
        _testTooDeep(Character.TYPE, quote("c"));
    }

    public void testDeepWrappingForStringLike() throws Exception
    {
        _testTooDeep(String.class, quote("abc"));
        _testTooDeep(ABC.class, quote("A"));
        _testTooDeep(UUID.class, quote("76e6d183-5f68-4afa-b94a-922c1fdb83f8"));
        _testTooDeep(Locale.class, quote("en_US"));
    }

    public void testDeepWrappingForDates() throws Exception
    {
        _testTooDeep(Date.class, "123");
        _testTooDeep(Calendar.class, "123");
        _testTooDeep(java.sql.Date.class, "123");
        _testTooDeep(java.sql.Timestamp.class, "123");
    }

    /*
    /**********************************************************
    /* Primitive array elements, bean properties
    /**********************************************************
     */

    public void testDeepWrappingForPrimitiveArrayElements() throws Exception
    {
        _testTooDeepElement(boolean[].class, "true");
        _testTooDeepElement(short[].class, "123");
        _testTooDeepElement(int[].class, "123");
        _testTooDeepElement(long[].class, "123");
        _testTooDeepElement(float[].class, "0.25");
        _testTooDeepElement(double[].class, "0.25");
    }

    public void testDeepWrappingForBeanProperties() throws Exception
    {
        _testTooDeepProperty("primInt", "123");
        _testTooDeepProperty("wrapperInt", "123");
        _testTooDeepProperty("primBoolean", "true");
        _testTooDeepProperty("primDouble", "0.25");
        _testTooDeepProperty("str", quote("abc"));
        _testTooDeepProperty("date", "123");
    }

    /*
    /**********************************************************
    /* Moderate nesting still works
    /**********************************************************
     */

    public void testAllowedNesting() throws Exception
    {
        assertEquals(Integer.valueOf(123),
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, "123"), Integer.class));
        assertEquals(Integer.valueOf(123),
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, "123"), Integer.TYPE));
        assertEquals(Boolean.TRUE,
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, "true"), Boolean.TYPE));
        assertEquals("abc",
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, quote("abc")), String.class));
        assertEquals(ABC.C,
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, quote("C")), ABC.class));
        assertEquals(new Date(123L),
                MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, "123"), Date.class));
        assertTrue(MAPPER.readValue(_nestedDoc(ALLOWED_NESTING, "true"),
                AtomicBoolean.class).get());

        int[] ints = MAPPER.readValue("[" + _nestedDoc(ALLOWED_NESTING, "7") + ", 8]",
                int[].class);
        assertEquals(2, ints.length);
        assertEquals(7, ints[0]);
        assertEquals(8, ints[1]);

        ScalarBean bean = MAPPER.readValue("{\"primInt\":" + _nestedDoc(ALLOWED_NESTING, "3")
                + ",\"wrapperInt\":" + _nestedDoc(ALLOWED_NESTING, "4")
                + ",\"str\":" + _nestedDoc(ALLOWED_NESTING, quote("foo")) + "}",
                ScalarBean.class);
        assertEquals(3, bean.primInt);
        assertEquals(Integer.valueOf(4), bean.wrapperInt);
        assertEquals("foo", bean.str);

        // and limit applies per-value, not cumulatively across values
        int[] many = MAPPER.readValue("[" + _nestedDoc(ALLOWED_NESTING, "1")
                + "," + _nestedDoc(ALLOWED_NESTING, "2")
                + "," + _nestedDoc(ALLOWED_NESTING, "3") + "]",
                int[].class);
        assertEquals(3, many.length);
        assertEquals(3, many[2]);
    }

    /*
    /**********************************************************
    /* Problem handler that swallows the failure must not
    /* re-enable unbounded recursion
    /**********************************************************
     */

    public void testLenientProblemHandlerStaysBounded() throws Exception
    {
        ObjectMapper mapper = jsonMapperBuilder()
                .enable(DeserializationFeature.UNWRAP_SINGLE_VALUE_ARRAYS)
                .addHandler(new LenientNestingHandler())
                .build();
        _testBounded(mapper, Integer.class, "123");
        _testBounded(mapper, Integer.TYPE, "123");
        _testBounded(mapper, Boolean.class, "true");
        _testBounded(mapper, String.class, quote("abc"));
        _testBounded(mapper, ABC.class, quote("A"));
        _testBounded(mapper, Date.class, "123");
        _testBounded(mapper, int[].class, "[" + _nestedDoc(TOO_DEEP_NESTING, "123") + "]");
    }

    /*
    /**********************************************************
    /* Helper methods
    /**********************************************************
     */

    private void _testTooDeep(Class<?> cls, String content) throws Exception
    {
        _verifyFailure(cls, _nestedDoc(TOO_DEEP_NESTING, content));
    }

    private void _testTooDeepElement(Class<?> arrayCls, String content) throws Exception
    {
        _verifyFailure(arrayCls, "[" + _nestedDoc(TOO_DEEP_NESTING, content) + "]");
    }

    private void _testTooDeepProperty(String propName, String content) throws Exception
    {
        _verifyFailure(ScalarBean.class, "{\"" + propName + "\":"
                + _nestedDoc(TOO_DEEP_NESTING, content) + "}");
    }

    private void _verifyFailure(Class<?> cls, String doc) throws Exception
    {
        try {
            MAPPER.readValue(doc, cls);
            fail("Should not pass for " + cls.getName());
        } catch (MismatchedInputException e) {
            verifyException(e, "Cannot deserialize");
            verifyException(e, "nested Arrays not allowed");
        }
    }

    private void _testBounded(ObjectMapper mapper, Class<?> cls, String content) throws Exception
    {
        final String doc = content.startsWith("[")
                ? content : _nestedDoc(TOO_DEEP_NESTING, content);
        try {
            mapper.readValue(doc, cls);
        } catch (JsonMappingException e) {
            // Bounded failure is acceptable: what matters is that the handler
            // returning a value does not lead to StackOverflowError
            ;
        }
    }

    private static String _nestedDoc(int nesting, String content) {
        StringBuilder sb = new StringBuilder(nesting * 2 + content.length() + 2);
        for (int i = 0; i < nesting; ++i) {
            sb.append('[');
            if ((i & 63) == 0) {
                sb.append('\n');
            }
        }
        sb.append(content);
        for (int i = 0; i < nesting; ++i) {
            sb.append(']');
            if ((i & 63) == 0) {
                sb.append('\n');
            }
        }
        return sb.toString();
    }
}
