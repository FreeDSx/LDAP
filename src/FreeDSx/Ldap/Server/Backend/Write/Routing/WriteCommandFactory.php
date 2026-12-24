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

namespace FreeDSx\Ldap\Server\Backend\Write\Routing;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteSubtreeCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use LogicException;

/**
 * Translates LDAP protocol request objects into write command DTOs, refusing those no command could carry out.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WriteCommandFactory
{
    public function __construct(
        private GeneratedEntryGuard $generatedEntries = new GeneratedEntryGuard(),
        private ReservedContextWriteGuard $reservedContexts = new ReservedContextWriteGuard(
            new NamingContextRegistry([]),
            new SeededEntries(),
        ),
    ) {}

    /**
     * @throws OperationException
     * @throws LogicException when a bulk load carries anything but an add
     */
    public function fromRequest(
        RequestInterface $request,
        WriteContext $context,
    ): WriteRequestInterface {
        $this->assertBulkLoadOnlyAdds(
            $request,
            $context,
        );
        $this->generatedEntries->assertWritable($request);
        $this->reservedContexts->assertWritable(
            $request,
            isBulkLoad: $context->bulkLoadOptions() !== null,
        );

        return match (true) {
            $request instanceof AddRequest => $this->addCommand($request),
            $request instanceof DeleteRequest => $this->deleteCommand($request, $context),
            $request instanceof ModifyRequest => new UpdateCommand(
                $request->getDn(),
                $request->getChanges(),
            ),
            $request instanceof ModifyDnRequest => $this->moveCommand($request),
            default => throw new OperationException(
                'The requested operation is not supported.',
                ResultCode::NO_SUCH_OPERATION,
            ),
        };
    }

    /**
     * A bulk load parks references to entries it has not stored yet, and only an add leaves those references whole.
     *
     * @throws LogicException
     */
    private function assertBulkLoadOnlyAdds(
        RequestInterface $request,
        WriteContext $context,
    ): void {
        if ($context->bulkLoadOptions() === null || $request instanceof AddRequest) {
            return;
        }

        throw new LogicException('A bulk load only adds entries.');
    }

    /**
     * @throws OperationException
     */
    private function addCommand(AddRequest $request): AddCommand
    {
        $this->assertUtf8($request->getEntry()->getDn());

        return new AddCommand($request->getEntry());
    }

    /**
     * @throws OperationException
     */
    private function assertUtf8(Dn $dn): void
    {
        if ($dn->isUtf8()) {
            return;
        }

        throw new OperationException(
            'The DN is not encoded as UTF-8.',
            ResultCode::INVALID_DN_SYNTAX,
        );
    }

    /**
     * A control decides whether the delete stops at the entry or takes everything beneath it.
     */
    private function deleteCommand(
        DeleteRequest $request,
        WriteContext $context,
    ): WriteRequestInterface {
        return $context->getControls()->has(Control::OID_SUBTREE_DELETE)
            ? new DeleteSubtreeCommand($request->getDn())
            : new DeleteCommand($request->getDn());
    }

    /**
     * An unescaped comma parses without complaint and then reads as an RDN separator, which would land the entry
     * under a name the client never asked for.
     *
     * @throws OperationException
     */
    private function moveCommand(ModifyDnRequest $request): MoveCommand
    {
        if ($request->getNewRdn()->hasUnescapedComma()) {
            throw new OperationException(
                'The new RDN contains an unescaped comma.',
                ResultCode::INVALID_DN_SYNTAX,
            );
        }
        // A RelativeLDAPDN is an LDAPString, so bytes that do not spell one cannot name an entry.
        if (!Text::isUtf8($request->getNewRdn()->toString())) {
            throw new OperationException(
                'The new RDN is not encoded as UTF-8.',
                ResultCode::INVALID_DN_SYNTAX,
            );
        }
        $this->assertUtf8(OperationTargetDn::resultOf($request));

        return new MoveCommand(
            $request->getDn(),
            $request->getNewRdn(),
            $request->getDeleteOldRdn(),
            $request->getNewParentDn(),
        );
    }
}
