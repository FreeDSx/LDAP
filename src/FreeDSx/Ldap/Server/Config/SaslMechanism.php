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

namespace FreeDSx\Ldap\Server\Config;

/**
 * A SASL mechanism the server can offer, without channel binding variants as PHP exposes no data to bind them to.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum SaslMechanism: string
{
    case External = 'EXTERNAL';

    case Plain = 'PLAIN';

    case CramMd5 = 'CRAM-MD5';

    case ScramSha1 = 'SCRAM-SHA-1';

    case ScramSha224 = 'SCRAM-SHA-224';

    case ScramSha256 = 'SCRAM-SHA-256';

    case ScramSha384 = 'SCRAM-SHA-384';

    case ScramSha512 = 'SCRAM-SHA-512';

    case ScramSha3512 = 'SCRAM-SHA3-512';
}
