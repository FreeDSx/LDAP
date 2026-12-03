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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;

/**
 * A VLV search the server serviced and refused, answered as a VLV error with the reason in the VLV response.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class VlvRefusedException extends OperationException
{
    /**
     * @param int $contentCount The list size the server counted before refusing, or 0 when it counted none.
     * @throws InvalidArgumentException
     */
    public function __construct(
        int $vlvResult,
        string $message,
        int $contentCount = 0,
        ?SortingResponseControl $sortResponse = null,
    ) {
        if ($vlvResult === ResultCode::SUCCESS) {
            throw new InvalidArgumentException('A refused VLV search cannot report success in its VLV response.');
        }
        $controls = new ControlBag(new VlvResponseControl(
            offset: 0,
            count: $contentCount,
            result: $vlvResult,
        ));

        if ($sortResponse !== null) {
            $controls->add($sortResponse);
        }

        parent::__construct(
            $message,
            ResultCode::VIRTUAL_LIST_VIEW_ERROR,
            controls: $controls,
        );
    }
}
