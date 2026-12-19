<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Schema\Definition;

/**
 * OIDs and descriptions for standard LDAP syntaxes (RFC 4517, RFC 4523, and RFC 2252 for Audio and Binary).
 *
 * @api
 */
final class SyntaxOid
{
    public const OID_DIRECTORY_STRING = '1.3.6.1.4.1.1466.115.121.1.15';

    public const DESC_DIRECTORY_STRING = 'Directory String';

    public const OID_DISTINGUISHED_NAME = '1.3.6.1.4.1.1466.115.121.1.12';

    public const DESC_DISTINGUISHED_NAME = 'DN';

    public const OID_INTEGER = '1.3.6.1.4.1.1466.115.121.1.27';

    public const DESC_INTEGER = 'INTEGER';

    public const OID_BOOLEAN = '1.3.6.1.4.1.1466.115.121.1.7';

    public const DESC_BOOLEAN = 'Boolean';

    public const OID_GENERALIZED_TIME = '1.3.6.1.4.1.1466.115.121.1.24';

    public const DESC_GENERALIZED_TIME = 'Generalized Time';

    public const OID_OCTET_STRING = '1.3.6.1.4.1.1466.115.121.1.40';

    public const DESC_OCTET_STRING = 'Octet String';

    public const OID_TELEPHONE_NUMBER = '1.3.6.1.4.1.1466.115.121.1.50';

    public const DESC_TELEPHONE_NUMBER = 'Telephone Number';

    public const OID_IA5_STRING = '1.3.6.1.4.1.1466.115.121.1.26';

    public const DESC_IA5_STRING = 'IA5 String';

    public const OID_BIT_STRING = '1.3.6.1.4.1.1466.115.121.1.6';

    public const DESC_BIT_STRING = 'Bit String';

    public const OID_NAME_AND_OPTIONAL_UID = '1.3.6.1.4.1.1466.115.121.1.34';

    public const DESC_NAME_AND_OPTIONAL_UID = 'Name And Optional UID';

    public const OID_NUMERIC_STRING = '1.3.6.1.4.1.1466.115.121.1.36';

    public const DESC_NUMERIC_STRING = 'Numeric String';

    public const OID_OID = '1.3.6.1.4.1.1466.115.121.1.38';

    public const DESC_OID = 'OID';

    public const OID_PRINTABLE_STRING = '1.3.6.1.4.1.1466.115.121.1.44';

    public const DESC_PRINTABLE_STRING = 'Printable String';

    public const OID_COUNTRY_STRING = '1.3.6.1.4.1.1466.115.121.1.11';

    public const DESC_COUNTRY_STRING = 'Country String';

    public const OID_POSTAL_ADDRESS = '1.3.6.1.4.1.1466.115.121.1.41';

    public const DESC_POSTAL_ADDRESS = 'Postal Address';

    public const OID_DELIVERY_METHOD = '1.3.6.1.4.1.1466.115.121.1.14';

    public const DESC_DELIVERY_METHOD = 'Delivery Method';

    public const OID_FACSIMILE_TELEPHONE_NUMBER = '1.3.6.1.4.1.1466.115.121.1.22';

    public const DESC_FACSIMILE_TELEPHONE_NUMBER = 'Facsimile Telephone Number';

    public const OID_TELETEX_TERMINAL_IDENTIFIER = '1.3.6.1.4.1.1466.115.121.1.51';

    public const DESC_TELETEX_TERMINAL_IDENTIFIER = 'Teletex Terminal Identifier';

    public const OID_TELEX_NUMBER = '1.3.6.1.4.1.1466.115.121.1.52';

    public const DESC_TELEX_NUMBER = 'Telex Number';

    public const OID_GUIDE = '1.3.6.1.4.1.1466.115.121.1.25';

    public const DESC_GUIDE = 'Guide';

    public const OID_ENHANCED_GUIDE = '1.3.6.1.4.1.1466.115.121.1.21';

    public const DESC_ENHANCED_GUIDE = 'Enhanced Guide';

    public const OID_JPEG = '1.3.6.1.4.1.1466.115.121.1.28';

    public const DESC_JPEG = 'JPEG';

    public const OID_FAX = '1.3.6.1.4.1.1466.115.121.1.23';

    public const DESC_FAX = 'Fax';

    public const OID_CERTIFICATE = '1.3.6.1.4.1.1466.115.121.1.8';

    public const DESC_CERTIFICATE = 'X.509 Certificate';

    public const OID_CERTIFICATE_LIST = '1.3.6.1.4.1.1466.115.121.1.9';

    public const DESC_CERTIFICATE_LIST = 'X.509 Certificate List';

    public const OID_CERTIFICATE_PAIR = '1.3.6.1.4.1.1466.115.121.1.10';

    public const DESC_CERTIFICATE_PAIR = 'X.509 Certificate Pair';

    public const OID_SUPPORTED_ALGORITHM = '1.3.6.1.4.1.1466.115.121.1.49';

    public const DESC_SUPPORTED_ALGORITHM = 'X.509 Supported Algorithm';

    public const OID_AUDIO = '1.3.6.1.4.1.1466.115.121.1.4';

    public const DESC_AUDIO = 'Audio';

    public const OID_BINARY = '1.3.6.1.4.1.1466.115.121.1.5';

    public const DESC_BINARY = 'Binary';

    public const OID_ATTRIBUTE_TYPE_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.3';

    public const DESC_ATTRIBUTE_TYPE_DESCRIPTION = 'Attribute Type Description';

    public const OID_DIT_CONTENT_RULE_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.16';

    public const DESC_DIT_CONTENT_RULE_DESCRIPTION = 'DIT Content Rule Description';

    public const OID_DIT_STRUCTURE_RULE_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.17';

    public const DESC_DIT_STRUCTURE_RULE_DESCRIPTION = 'DIT Structure Rule Description';

    public const OID_MATCHING_RULE_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.30';

    public const DESC_MATCHING_RULE_DESCRIPTION = 'Matching Rule Description';

    public const OID_MATCHING_RULE_USE_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.31';

    public const DESC_MATCHING_RULE_USE_DESCRIPTION = 'Matching Rule Use Description';

    public const OID_NAME_FORM_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.35';

    public const DESC_NAME_FORM_DESCRIPTION = 'Name Form Description';

    public const OID_OBJECT_CLASS_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.37';

    public const DESC_OBJECT_CLASS_DESCRIPTION = 'Object Class Description';

    public const OID_LDAP_SYNTAX_DESCRIPTION = '1.3.6.1.4.1.1466.115.121.1.54';

    public const DESC_LDAP_SYNTAX_DESCRIPTION = 'LDAP Syntax Description';

    public const OID_SUBTREE_SPECIFICATION = '1.3.6.1.4.1.1466.115.121.1.45';

    public const DESC_SUBTREE_SPECIFICATION = 'Subtree Specification';

    public const OID_UUID = '1.3.6.1.1.16.1';

    public const DESC_UUID = 'UUID';

    public const OID_SUBSTRING_ASSERTION = '1.3.6.1.4.1.1466.115.121.1.58';

    public const DESC_SUBSTRING_ASSERTION = 'Substring Assertion';

    private function __construct() {}
}
